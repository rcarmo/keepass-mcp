package keepassmcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

func TestFullStreamableHTTPCaddyBearerUnlockAgentWorkflowAndWebUI(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "prod.kdbx")
	bearerToken := "mcp-bearer-unlocks-kdbx-2026!"

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        kdbxPath,
		CreateIfMissing: true,
		CacheTTL:        time.Minute,
		DefaultDBName:   "Prod Vault",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed database with bearerToken
	if _, err := mgr.Authenticate(context.Background(), bearerToken); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		Vault:       mgr,
		EnableWebUI: true,
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv.StreamableHTTPHandler(umcp.HTTPConfig{
		Host:       "127.0.0.1",
		Endpoint:   "/mcp",
		TrustProxy: true,
	}))
	defer ts.Close()

	// Helper to send authenticated MCP JSON-RPC POST via simulated Caddy headers
	var sessionID string
	mcpCall := func(t *testing.T, token string, body string) (*http.Response, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "vault.internal.example")
		req.Header.Set("X-Forwarded-For", "198.51.100.42")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
			req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var parsed map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &parsed)
		}
		return resp, parsed
	}

	// 1. Wrong Bearer token on /mcp -> 401 Unauthorized
	badResp, _ := mcpCall(t, "wrong-kdbx-password", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	if badResp.StatusCode != http.StatusUnauthorized || badResp.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("expected 401 Bearer on wrong KDBX password, got %d", badResp.StatusCode)
	}

	// 2. Valid Bearer token unlocks KDBX & initializes MCP session
	initResp, initJSON := mcpCall(t, bearerToken, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"pi-agent","version":"1.0"}}}`)
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initialize, got %d", initResp.StatusCode)
	}
	sessionID = initResp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("missing Mcp-Session-Id")
	}
	instructions := initJSON["result"].(map[string]any)["instructions"].(string)
	if !strings.Contains(instructions, "tokens/<provider>/<env>/<purpose>") {
		t.Fatalf("expected namespacing instructions in initialize, got: %s", instructions)
	}

	// 3. keepass_help returns structured workflow plan
	_, helpJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":2,"method":"tools/call",
		"params":{"name":"keepass_help","arguments":{"task":"save a github actions api token"}}
	}`)
	helpStructured := helpJSON["result"].(map[string]any)["structuredContent"].(map[string]any)
	if helpStructured["goal"] != "store_service_token" {
		t.Fatalf("expected goal store_service_token, got %#v", helpStructured)
	}

	// 4. keepass_upsert_entry creates a service token with server-side CSPRNG secret
	_, upJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":3,"method":"tools/call",
		"params":{
			"name":"keepass_upsert_entry",
			"arguments":{
				"path":"tokens/github.com/prod/actions-release",
				"kind":"service_token",
				"username":"ghp_prefix_91a2",
				"generate_password":true,
				"generator":{"kind":"token","bytes":32,"prefix":"ghp_"},
				"expires_at":"2027-12-31",
				"tags":["prod","service-token"],
				"fields":{"mcp.env":"prod","mcp.scopes":"contents:write,packages:write"}
			}
		}
	}`)
	upRes := upJSON["result"].(map[string]any)["structuredContent"].(map[string]any)
	if upRes["created"] != true {
		t.Fatalf("expected created=true, got %#v", upJSON)
	}

	// 5. keepass_search finds it without leaking the generated token!
	_, searchJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":4,"method":"tools/call",
		"params":{"name":"keepass_search","arguments":{"query":"actions-release"}}
	}`)
	searchText := searchJSON["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	// Fetch actual secret to ensure it isn't in searchText
	_, secJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":5,"method":"tools/call",
		"params":{"name":"keepass_get_secret","arguments":{"target":"tokens/github.com/prod/actions-release","field":"token"}}
	}`)
	secretVal := secJSON["result"].(map[string]any)["structuredContent"].(map[string]any)["value"].(string)
	if !strings.HasPrefix(secretVal, "ghp_") || strings.Contains(searchText, secretVal) {
		t.Fatalf("secret either invalid or leaked in search output! secret=%q", secretVal)
	}

	// 6. Configure OTP and read live 6-digit code
	_, _ = mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":6,"method":"tools/call",
		"params":{"name":"keepass_configure_otp","arguments":{"target":"tokens/github.com/prod/actions-release","secret":"JBSWY3DPEHPK3PXP","issuer":"GitHub"}}
	}`)
	_, otpJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":7,"method":"tools/call",
		"params":{"name":"keepass_get_otp","arguments":{"target":"tokens/github.com/prod/actions-release"}}
	}`)
	otpSC := otpJSON["result"].(map[string]any)["structuredContent"].(map[string]any)
	if len(otpSC["code"].(string)) != 6 || otpSC["otpauth_uri"] != nil {
		t.Fatalf("unexpected OTP response: %#v", otpSC)
	}

	// 7. Store SSH key and inspect fingerprint
	_, _ = mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":8,"method":"tools/call",
		"params":{"name":"keepass_store_key","arguments":{"path":"keys/ssh/github.com/deploy","key_type":"ssh","generate":true}}
	}`)
	_, keyJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":9,"method":"tools/call",
		"params":{"name":"keepass_inspect_key","arguments":{"target":"keys/ssh/github.com/deploy"}}
	}`)
	insp := keyJSON["result"].(map[string]any)["structuredContent"].(map[string]any)["inspection"].(map[string]any)
	if !strings.HasPrefix(insp["fingerprint_sha256"].(string), "SHA256:") {
		t.Fatalf("expected SHA256 fingerprint, got %#v", insp)
	}

	// 8. Prompts, Guideline Resources, Vault Templated Resources, and Completions
	_, promptJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":10,"method":"prompts/get",
		"params":{"name":"store_service_token","arguments":{"provider":"cloudflare.com","purpose":"dns-acme","environment":"prod"}}
	}`)
	promptMsgs := promptJSON["result"].(map[string]any)["messages"].([]any)
	if len(promptMsgs) == 0 {
		t.Fatalf("expected prompt messages, got %#v", promptJSON)
	}

	_, resJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":11,"method":"resources/read",
		"params":{"uri":"keepass://guidelines/namespacing"}
	}`)
	resContents := resJSON["result"].(map[string]any)["contents"].([]any)
	if !strings.Contains(resContents[0].(map[string]any)["text"].(string), "Canonical Item Namespacing") {
		t.Fatalf("unexpected guideline resource content: %#v", resContents)
	}

	_, compJSON := mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":12,"method":"completion/complete",
		"params":{"ref":{"type":"ref/prompt","name":"rotate_credential"},"argument":{"name":"target","value":"tokens/"}}
	}`)
	compVals := compJSON["result"].(map[string]any)["completion"].(map[string]any)["values"].([]any)
	if len(compVals) != 1 || compVals[0].(string) != "tokens/github.com/prod/actions-release" {
		t.Fatalf("expected completion match for tokens/, got %#v", compVals)
	}

	// 9. Subscribe to keepass://vault/summary over SSE GET, then edit via the co-hosted Web UI and verify live MCP notification!
	_, _ = mcpCall(t, bearerToken, `{
		"jsonrpc":"2.0","id":13,"method":"resources/subscribe",
		"params":{"uri":"keepass://vault/summary"}
	}`)

	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/mcp", nil)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("Authorization", "Bearer "+bearerToken)
	sseReq.Header.Set("Mcp-Session-Id", sessionID)
	sseReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()

	// Log into Web UI on the same listener (/login & /api/auth/login) and save an entry!
	jar, _ := cookiejar.New(nil)
	uiClient := &http.Client{Jar: jar}
	uiLoginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"token":"`+bearerToken+`"}`))
	uiLoginReq.Header.Set("Content-Type", "application/json")
	uiLoginReq.Header.Set("X-Keepass-UI", "1")
	uiLoginResp, err := uiClient.Do(uiLoginReq)
	if err != nil || uiLoginResp.StatusCode != http.StatusOK {
		t.Fatalf("Web UI login on shared listener failed: %v %v", uiLoginResp, err)
	}
	_ = uiLoginResp.Body.Close()

	uiCreateReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/entries", strings.NewReader(`{
		"path":"notes/runbooks/emergency-contact",
		"title":"emergency-contact",
		"kind":"note",
		"notes":"## Summary\nOn-call escalation runbook."
	}`))
	uiCreateReq.Header.Set("Content-Type", "application/json")
	uiCreateReq.Header.Set("X-Keepass-UI", "1")
	uiCreateResp, err := uiClient.Do(uiCreateReq)
	if err != nil || uiCreateResp.StatusCode != http.StatusOK {
		t.Fatalf("Web UI create entry failed: %v %v", uiCreateResp, err)
	}
	_ = uiCreateResp.Body.Close()

	// Verify MCP SSE stream received notifications/resources/updated for keepass://vault/summary!
	sseReader := bufio.NewReader(sseResp.Body)
	gotResourceUpdate := false
	for {
		line, err := sseReader.ReadString('\n')
		if err != nil {
			break
		}
		if strings.Contains(line, "notifications/resources/updated") && strings.Contains(line, "keepass://vault/summary") {
			gotResourceUpdate = true
			break
		}
	}
	if !gotResourceUpdate {
		t.Fatal("expected MCP SSE subscriber to receive notifications/resources/updated when Web UI saved an entry")
	}
}

func TestPermanentDeleteFormElicitationDeclineAndAccept(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "elicit.kdbx")
	bearerToken := "elicit-vault-master-key"

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        kdbxPath,
		CreateIfMissing: true,
		CacheTTL:        time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := vault.WithToken(context.Background(), bearerToken)
	if _, err := mgr.Authenticate(ctx, bearerToken); err != nil {
		t.Fatal(err)
	}
	noteText := "Critical entry"
	_, err = mgr.UpsertEntry(ctx, vault.UpsertEntryInput{
		Path:  "notes/critical/do-not-lose",
		Kind:  "note",
		Notes: &noteText,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{Vault: mgr, EnableWebUI: false})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.StreamableHTTPHandler(umcp.HTTPConfig{
		Host:     "127.0.0.1",
		Endpoint: "/mcp",
	}))
	defer ts.Close()

	// Initialize session declaring elicitation.form capability
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":1,"method":"initialize",
		"params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}}}
	}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer "+bearerToken)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = initResp.Body.Close()
	sid := initResp.Header.Get("Mcp-Session-Id")

	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/mcp", nil)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("Authorization", "Bearer "+bearerToken)
	sseReq.Header.Set("Mcp-Session-Id", sid)
	sseReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()

	// First elicitation -> decline; Second elicitation -> accept with confirm=true
	attempt := 0
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			raw := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			if raw == "" {
				continue
			}
			var msg map[string]any
			if err := json.Unmarshal([]byte(raw), &msg); err != nil || msg["method"] != "elicitation/create" {
				continue
			}
			attempt++
			var resultBody map[string]any
			if attempt == 1 {
				resultBody = map[string]any{"action": "decline"}
			} else {
				resultBody = map[string]any{"action": "accept", "content": map[string]any{"confirm": true}}
			}
			reply, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result":  resultBody,
			})
			ansReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(string(reply)))
			ansReq.Header.Set("Content-Type", "application/json")
			ansReq.Header.Set("Authorization", "Bearer "+bearerToken)
			ansReq.Header.Set("Mcp-Session-Id", sid)
			ansReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
			r, err := http.DefaultClient.Do(ansReq)
			if err == nil {
				_ = r.Body.Close()
			}
		}
	}()

	time.Sleep(30 * time.Millisecond)

	callDelete := func(id int) map[string]any {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
			"jsonrpc":"2.0","id":2,"method":"tools/call",
			"params":{"name":"keepass_delete_entry","arguments":{"target":"notes/critical/do-not-lose","permanent":true}}
		}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var parsed map[string]any
		_ = json.Unmarshal(body, &parsed)
		return parsed["result"].(map[string]any)["structuredContent"].(map[string]any)
	}

	// 1. User declines -> cancelled, entry still exists!
	res1 := callDelete(2)
	if res1["status"] != "cancelled" {
		t.Fatalf("expected status=cancelled when user declines elicitation, got %#v", res1)
	}
	if _, err := mgr.GetEntry(ctx, "notes/critical/do-not-lose", false, false); err != nil {
		t.Fatalf("entry should NOT have been deleted after decline: %v", err)
	}

	// 2. User accepts -> permanently deleted!
	res2 := callDelete(3)
	if res2["status"] != "deleted" {
		t.Fatalf("expected status=deleted when user accepts elicitation, got %#v", res2)
	}
	if _, err := mgr.GetEntry(ctx, "notes/critical/do-not-lose", false, false); err == nil {
		t.Fatal("entry should have been permanently purged after accept")
	}
}
