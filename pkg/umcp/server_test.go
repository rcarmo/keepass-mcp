package umcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type calcAddArgs struct {
	A    int    `json:"a" desc:"First integer"`
	B    int    `json:"b" desc:"Second integer"`
	Mode string `json:"mode,omitempty" enum:"fast,safe" desc:"Execution mode"`
	Loud bool   `json:"loud,omitempty"`
}

type calcAddResult struct {
	Sum  int    `json:"sum"`
	Mode string `json:"mode"`
}

type greetPromptArgs struct {
	Name   string `json:"name" desc:"Recipient name"`
	Formal bool   `json:"formal,omitempty" desc:"Formal style"`
}

func newFixtureServer() *Server {
	s := NewServer("test-umcp", "1.0.0")
	s.Title = "Test uMCP"
	s.TrustProxyHeaders = true
	s.KeepaliveInterval = 5 * time.Second

	s.AuthenticateFunc = func(ctx context.Context, method, path string, headers map[string]string, peer string) (*Principal, context.Context, error) {
		if method == "STDIO" {
			return &Principal{Name: "stdio"}, ctx, nil
		}
		auth := headers["authorization"]
		if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			return nil, ctx, nil
		}
		tok := strings.TrimSpace(auth[7:])
		if tok != "token-alice" && tok != "token-bob" {
			return nil, ctx, nil
		}
		return &Principal{Name: "user:" + tok}, ctx, nil
	}

	s.HTTPRouteFunc = func(ctx context.Context, method, path string, headers map[string]string, body []byte, peer string) (*HTTPResponse, error) {
		if method == http.MethodGet && path == "/healthz" {
			return &HTTPResponse{
				Status:      http.StatusOK,
				ContentType: "application/json",
				Body:        []byte(`{"status":"ok"}`),
			}, nil
		}
		return nil, nil
	}

	RegisterTool(s, "get_sum", "Add two integers", func(ctx context.Context, args calcAddArgs) (calcAddResult, error) {
		mode := args.Mode
		if mode == "" {
			mode = "safe"
		}
		return calcAddResult{Sum: args.A + args.B, Mode: mode}, nil
	})

	RegisterTool(s, "delete_item", "Delete an item", func(ctx context.Context, args struct {
		ID string `json:"id"`
	}) (string, error) {
		if args.ID == "missing" {
			return "", NewToolError("item %q does not exist", args.ID)
		}
		return "deleted:" + args.ID, nil
	})

	RegisterPrompt(s, "greet", "Greet someone.\nCategories: social, greeting", nil, func(ctx context.Context, args greetPromptArgs) (any, error) {
		if args.Formal {
			return "Good day, " + args.Name + ".", nil
		}
		return "Hi " + args.Name + "!", nil
	})

	s.RegisterResource("umcp://test/motd", "motd", "MOTD", "Message of the day", "text/plain", func(ctx context.Context, uri string) ([]ResourceContent, error) {
		return []ResourceContent{{URI: uri, Text: "welcome"}}, nil
	})

	_ = s.RegisterResourceTemplate("umcp://test/group/{path+}", "group_view", "Group View", "Read group path", "application/json", func(ctx context.Context, uri string, params map[string]string) ([]ResourceContent, error) {
		raw, _ := json.Marshal(map[string]string{"path": params["path"]})
		return []ResourceContent{{URI: uri, MimeType: "application/json", Text: string(raw)}}, nil
	})

	s.RegisterCompletionProvider("ref/resource", "umcp://test/group/{path+}", "path", func(ctx context.Context, prefix string, arguments map[string]string) (CompletionResult, error) {
		return CompletionResult{Values: []string{"tokens/github", "tokens/openai", "logins/github.com"}}, nil
	})

	return s
}

func TestSchemaValidationCoercionAndAnnotations(t *testing.T) {
	s := newFixtureServer()

	tools := s.DiscoverTools()
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}

	// Sorted alphabetically: delete_item, get_sum
	delAnn := tools[0]["annotations"].(map[string]any)
	if delAnn["destructiveHint"] != true || delAnn["readOnlyHint"] != false {
		t.Fatalf("unexpected delete_item annotations: %#v", delAnn)
	}
	getAnn := tools[1]["annotations"].(map[string]any)
	if getAnn["readOnlyHint"] != true || getAnn["destructiveHint"] != false {
		t.Fatalf("unexpected get_sum annotations: %#v", getAnn)
	}

	// Stringy client coercion ("7" -> 7, "true" -> true)
	rc2025 := RequestContext{ProtocolVersion: "2025-11-25"}
	resp := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":1,"method":"tools/call",
		"params":{"name":"get_sum","arguments":{"a":"7","b":5,"mode":"fast","loud":"true"}}
	}`), rc2025)
	res := resp["result"].(map[string]any)
	sc := res["structuredContent"].(map[string]any)
	if sc["sum"].(float64) != 12 {
		t.Fatalf("expected sum 12, got %#v", sc)
	}

	// Unknown parameter rejected -> isError: true on 2025-11-25, -32602 on 2025-03-26
	respUnknown := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":2,"method":"tools/call",
		"params":{"name":"get_sum","arguments":{"a":1,"b":2,"force":true}}
	}`), rc2025)
	resUnknown := respUnknown["result"].(map[string]any)
	if resUnknown["isError"] != true {
		t.Fatalf("expected isError=true on 2025-11-25, got %#v", respUnknown)
	}

	respUnknownOld := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":3,"method":"tools/call",
		"params":{"name":"get_sum","arguments":{"a":1,"b":2,"force":true}}
	}`), RequestContext{ProtocolVersion: "2025-03-26"})
	errObj := respUnknownOld["error"].(map[string]any)
	if errObj["code"].(int) != ErrCodeInvalidParams {
		t.Fatalf("expected -32602 on older revision, got %#v", errObj)
	}
}

func TestPromptsResourcesAndCompletions(t *testing.T) {
	s := newFixtureServer()
	rc := RequestContext{ProtocolVersion: "2025-11-25"}

	pList := s.ProcessRequest(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`), rc)
	prompts := pList["result"].(map[string]any)["prompts"].([]map[string]any)
	if len(prompts) != 1 || prompts[0]["name"] != "greet" {
		t.Fatalf("unexpected prompts list: %#v", prompts)
	}

	pGet := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":2,"method":"prompts/get",
		"params":{"name":"greet","arguments":{"name":"Ada","formal":"yes"}}
	}`), rc)
	msgs := pGet["result"].(map[string]any)["messages"].([]PromptMessage)
	if msgs[0].Content["text"] != "Good day, Ada." {
		t.Fatalf("unexpected prompt message: %#v", msgs)
	}

	// Multi-segment resource template read
	rRead := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":3,"method":"resources/read",
		"params":{"uri":"umcp://test/group/tokens/github/prod"}
	}`), rc)
	contents := rRead["result"].(map[string]any)["contents"].([]map[string]any)
	if !strings.Contains(contents[0]["text"].(string), "tokens/github/prod") {
		t.Fatalf("unexpected template content: %#v", contents)
	}

	// Unknown resource -> -32002
	rMiss := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":4,"method":"resources/read",
		"params":{"uri":"umcp://test/nope"}
	}`), rc)
	if rMiss["error"].(map[string]any)["code"].(int) != ErrCodeResourceNotFound {
		t.Fatalf("expected -32002, got %#v", rMiss)
	}

	// Completion
	comp := s.ProcessRequest(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":5,"method":"completion/complete",
		"params":{"ref":{"type":"ref/resource","uriTemplate":"umcp://test/group/{path+}"},"argument":{"name":"path","value":"tokens/"}}
	}`), rc)
	vals := comp["result"].(map[string]any)["completion"].(map[string]any)["values"].([]string)
	if len(vals) != 2 {
		t.Fatalf("expected 2 completion matches, got %#v", vals)
	}
}

func TestStreamableHTTPSessionsPrincipalBindingAndReplay(t *testing.T) {
	s := newFixtureServer()
	ts := httptest.NewServer(s.StreamableHTTPHandler(HTTPConfig{
		Host:       "127.0.0.1",
		Endpoint:   "/mcp",
		TrustProxy: true,
	}))
	defer ts.Close()

	// 1. /healthz works without auth
	hResp, err := http.Get(ts.URL + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %v %v", hResp, err)
	}
	_ = hResp.Body.Close()

	// 2. Missing bearer token -> 401 + WWW-Authenticate: Bearer
	reqUnauth, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqUnauth.Header.Set("Content-Type", "application/json")
	rUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	_ = rUnauth.Body.Close()
	if rUnauth.StatusCode != http.StatusUnauthorized || rUnauth.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("expected 401 Bearer, got %d %q", rUnauth.StatusCode, rUnauth.Header.Get("WWW-Authenticate"))
	}

	// 3. Initialize as Alice -> returns Mcp-Session-Id
	reqInit, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":1,"method":"initialize",
		"params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1.0"}}
	}`))
	reqInit.Header.Set("Content-Type", "application/json")
	reqInit.Header.Set("Authorization", "Bearer token-alice")
	reqInit.Header.Set("X-Forwarded-Proto", "https")
	reqInit.Header.Set("X-Forwarded-Host", "vault.example.com")
	reqInit.Header.Set("Origin", "https://vault.example.com")

	rInit, err := http.DefaultClient.Do(reqInit)
	if err != nil {
		t.Fatal(err)
	}
	defer rInit.Body.Close()
	if rInit.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initialize, got %d", rInit.StatusCode)
	}
	sessionID := rInit.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("missing Mcp-Session-Id")
	}
	if rInit.Header.Get("Access-Control-Allow-Origin") != "https://vault.example.com" {
		t.Fatalf("expected Caddy forwarded Origin CORS allow, got %q", rInit.Header.Get("Access-Control-Allow-Origin"))
	}

	// 4. Bob cannot hijack Alice's Mcp-Session-Id -> 403 Forbidden
	reqHijack, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	reqHijack.Header.Set("Content-Type", "application/json")
	reqHijack.Header.Set("Authorization", "Bearer token-bob")
	reqHijack.Header.Set("Mcp-Session-Id", sessionID)
	reqHijack.Header.Set("MCP-Protocol-Version", "2025-11-25")
	rHijack, err := http.DefaultClient.Do(reqHijack)
	if err != nil {
		t.Fatal(err)
	}
	_ = rHijack.Body.Close()
	if rHijack.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on session hijack, got %d", rHijack.StatusCode)
	}

	// 5. Open SSE GET stream as Alice, read priming ID, close stream, emit notification, reconnect with Last-Event-ID!
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	reqSSE, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/mcp", nil)
	reqSSE.Header.Set("Accept", "text/event-stream")
	reqSSE.Header.Set("Authorization", "Bearer token-alice")
	reqSSE.Header.Set("Mcp-Session-Id", sessionID)
	reqSSE.Header.Set("MCP-Protocol-Version", "2025-11-25")

	rSSE, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(rSSE.Body)
	var primingID string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("failed reading priming event: %v", err)
		}
		if strings.HasPrefix(line, "id: ") {
			primingID = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
			break
		}
	}
	cancelSSE()
	_ = rSSE.Body.Close()
	time.Sleep(30 * time.Millisecond)

	// Emit notification while stream is down
	s.NotifyToolListChanged()

	// Reconnect with Last-Event-ID -> must replay missed tools/list_changed!
	sseCtx2, cancelSSE2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelSSE2()
	reqSSE2, _ := http.NewRequestWithContext(sseCtx2, http.MethodGet, ts.URL+"/mcp", nil)
	reqSSE2.Header.Set("Accept", "text/event-stream")
	reqSSE2.Header.Set("Authorization", "Bearer token-alice")
	reqSSE2.Header.Set("Mcp-Session-Id", sessionID)
	reqSSE2.Header.Set("MCP-Protocol-Version", "2025-11-25")
	reqSSE2.Header.Set("Last-Event-ID", primingID)

	rSSE2, err := http.DefaultClient.Do(reqSSE2)
	if err != nil {
		t.Fatal(err)
	}
	defer rSSE2.Body.Close()
	if rSSE2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on resumed SSE stream, got %d", rSSE2.StatusCode)
	}
	reader2 := bufio.NewReader(rSSE2.Body)
	replayed := false
	for {
		line, err := reader2.ReadString('\n')
		if err != nil {
			break
		}
		if strings.Contains(line, "notifications/tools/list_changed") {
			replayed = true
			break
		}
	}
	if !replayed {
		t.Fatal("expected missed notification to be replayed via Last-Event-ID")
	}

	// 6. DELETE session
	reqDel, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	reqDel.Header.Set("Authorization", "Bearer token-alice")
	reqDel.Header.Set("Mcp-Session-Id", sessionID)
	reqDel.Header.Set("MCP-Protocol-Version", "2025-11-25")
	rDel, err := http.DefaultClient.Do(reqDel)
	if err != nil {
		t.Fatal(err)
	}
	_ = rDel.Body.Close()
	if rDel.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rDel.StatusCode)
	}

	// Subsequent use of deleted session -> 404
	reqAfter, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	reqAfter.Header.Set("Content-Type", "application/json")
	reqAfter.Header.Set("Authorization", "Bearer token-alice")
	reqAfter.Header.Set("Mcp-Session-Id", sessionID)
	reqAfter.Header.Set("MCP-Protocol-Version", "2025-11-25")
	rAfter, err := http.DefaultClient.Do(reqAfter)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, rAfter.Body)
	_ = rAfter.Body.Close()
	if rAfter.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after session DELETE, got %d", rAfter.StatusCode)
	}
}
