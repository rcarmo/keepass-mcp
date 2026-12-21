package umcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestElicitationSchemaAndCapabilityValidation(t *testing.T) {
	if ClientSupportsFormElicitation(map[string]any{"elicitation": map[string]any{}}, "2025-03-26") {
		t.Fatal("2025-03-26 must not enable form elicitation")
	}
	if !ClientSupportsFormElicitation(map[string]any{"elicitation": map[string]any{}}, "2025-06-18") {
		t.Fatal("2025-06-18 empty elicitation object must enable form elicitation")
	}
	if !ClientSupportsFormElicitation(map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}, "2025-11-25") {
		t.Fatal("2025-11-25 form elicitation capability must be accepted")
	}
	if ClientSupportsFormElicitation(map[string]any{"elicitation": map[string]any{"url": map[string]any{}}}, "2025-11-25") {
		t.Fatal("url-only elicitation capability must not enable form mode")
	}

	validSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name":    map[string]any{"type": "string", "minLength": 1, "maxLength": 40},
			"confirm": map[string]any{"type": "boolean"},
			"env":     map[string]any{"type": "string", "enum": []string{"prod", "dev"}},
			"scopes": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string", "enum": []string{"read", "write"}},
			},
		},
		"required": []string{"confirm"},
	}
	cleaned, err := ValidateElicitationSchema(validSchema)
	if err != nil {
		t.Fatalf("expected valid schema, got err: %v", err)
	}

	// Valid accept reply
	res, err := ParseElicitationResponse(map[string]any{
		"id": "req-1",
		"result": map[string]any{
			"action": "accept",
			"content": map[string]any{
				"name":    "Ada",
				"confirm": true,
				"env":     "prod",
				"scopes":  []any{"read"},
			},
		},
	}, cleaned)
	if err != nil || !res.Accepted() || res.Content["name"] != "Ada" {
		t.Fatalf("expected accepted elicitation result, got %#v (err=%v)", res, err)
	}

	// Nested object property must be rejected
	if _, err := ValidateElicitationSchema(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"nested": map[string]any{"type": "object"},
		},
	}); err == nil {
		t.Fatal("expected nested object property in requestedSchema to fail validation")
	}
}

func TestStreamableHTTPFormElicitationRoundTripAndTimeout(t *testing.T) {
	s := newFixtureServer()
	s.ElicitationTimeout = 150 * time.Millisecond

	RegisterTool(s, "confirm_booking", "Book a seat with form elicitation", func(ctx context.Context, args struct {
		Seat string `json:"seat"`
	}) (map[string]any, error) {
		if !s.CanElicit(ctx) {
			return map[string]any{"status": "unsupported"}, nil
		}
		ans, err := s.Elicit(ctx, "Confirm seat "+args.Seat+"?", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"confirm": map[string]any{"type": "boolean"},
				"notes":   map[string]any{"type": "string"},
			},
			"required": []string{"confirm"},
		}, 2*time.Second)
		if err != nil {
			return nil, NewToolError("%s", err.Error())
		}
		return map[string]any{
			"action":  ans.Action,
			"content": ans.Content,
		}, nil
	})

	RegisterTool(s, "slow_elicit", "Elicit with tiny timeout", func(ctx context.Context, _ EmptyStruct) (string, error) {
		_, err := s.Elicit(ctx, "Will time out", map[string]any{
			"type":       "object",
			"properties": map[string]any{"ok": map[string]any{"type": "boolean"}},
			"required":   []string{"ok"},
		}, 80*time.Millisecond)
		if !errors.Is(err, ErrElicitationFailed) {
			return "", NewToolError("expected ErrElicitationFailed, got %v", err)
		}
		return "timed_out", nil
	})

	ts := httptest.NewServer(s.StreamableHTTPHandler(HTTPConfig{
		Host:     "127.0.0.1",
		Endpoint: "/mcp",
	}))
	defer ts.Close()

	// 1. Initialize with elicitation.form capability on 2025-11-25
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":1,"method":"initialize",
		"params":{
			"protocolVersion":"2025-11-25",
			"capabilities":{"elicitation":{"form":{}}},
			"clientInfo":{"name":"elicit-client","version":"1.0"}
		}
	}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer token-alice")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = initResp.Body.Close()
	sessionID := initResp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("missing Mcp-Session-Id")
	}

	// Before GET SSE stream opens, CanElicit must be false (no server->client channel yet)
	preReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":2,"method":"tools/call",
		"params":{"name":"confirm_booking","arguments":{"seat":"12A"}}
	}`))
	preReq.Header.Set("Content-Type", "application/json")
	preReq.Header.Set("Authorization", "Bearer token-alice")
	preReq.Header.Set("Mcp-Session-Id", sessionID)
	preReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	preResp, err := http.DefaultClient.Do(preReq)
	if err != nil {
		t.Fatal(err)
	}
	preBody, _ := io.ReadAll(preResp.Body)
	_ = preResp.Body.Close()
	if !strings.Contains(string(preBody), `"status":"unsupported"`) {
		t.Fatalf("expected unsupported before GET SSE stream opens, got: %s", string(preBody))
	}

	// 2. Open GET /mcp SSE stream and handle incoming elicitation/create
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/mcp", nil)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("Authorization", "Bearer token-alice")
	sseReq.Header.Set("Mcp-Session-Id", sessionID)
	sseReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()

	cancelledNotifs := make(chan string, 2)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			data := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			if data == "" {
				continue
			}
			var msg map[string]any
			if err := json.Unmarshal([]byte(data), &msg); err != nil {
				continue
			}
			if msg["method"] == "elicitation/create" {
				params := msg["params"].(map[string]any)
				promptMsg, _ := params["message"].(string)
				if strings.Contains(promptMsg, "Will time out") {
					// Intentionally do not reply so server times out and emits notifications/cancelled
					continue
				}
				replyPayload, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result": map[string]any{
						"action": "accept",
						"content": map[string]any{
							"confirm": true,
							"notes":   "Window seat confirmed",
						},
					},
				})
				ansReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(string(replyPayload)))
				ansReq.Header.Set("Content-Type", "application/json")
				ansReq.Header.Set("Authorization", "Bearer token-alice")
				ansReq.Header.Set("Mcp-Session-Id", sessionID)
				ansReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
				r, err := http.DefaultClient.Do(ansReq)
				if err == nil {
					_ = r.Body.Close()
				}
			} else if msg["method"] == "notifications/cancelled" {
				params, _ := msg["params"].(map[string]any)
				reqID, _ := params["requestId"].(string)
				cancelledNotifs <- reqID
			}
		}
	}()

	// Wait briefly for SSE stream registration
	time.Sleep(30 * time.Millisecond)

	// 3. Call confirm_booking -> must round-trip elicitation/create over SSE + POST!
	callReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":3,"method":"tools/call",
		"params":{"name":"confirm_booking","arguments":{"seat":"12A"}}
	}`))
	callReq.Header.Set("Content-Type", "application/json")
	callReq.Header.Set("Authorization", "Bearer token-alice")
	callReq.Header.Set("Mcp-Session-Id", sessionID)
	callReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	callResp, err := http.DefaultClient.Do(callReq)
	if err != nil {
		t.Fatal(err)
	}
	callBody, _ := io.ReadAll(callResp.Body)
	_ = callResp.Body.Close()
	if !strings.Contains(string(callBody), "Window seat confirmed") {
		t.Fatalf("expected elicited notes in tool result, got: %s", string(callBody))
	}

	// 4. Call slow_elicit -> must time out and emit notifications/cancelled!
	slowReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":4,"method":"tools/call",
		"params":{"name":"slow_elicit"}
	}`))
	slowReq.Header.Set("Content-Type", "application/json")
	slowReq.Header.Set("Authorization", "Bearer token-alice")
	slowReq.Header.Set("Mcp-Session-Id", sessionID)
	slowReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	slowResp, err := http.DefaultClient.Do(slowReq)
	if err != nil {
		t.Fatal(err)
	}
	slowBody, _ := io.ReadAll(slowResp.Body)
	_ = slowResp.Body.Close()
	if !strings.Contains(string(slowBody), "timed_out") {
		t.Fatalf("expected timed_out result, got: %s", string(slowBody))
	}
	select {
	case cid := <-cancelledNotifs:
		if !strings.HasPrefix(cid, "umcp-elicit-") {
			t.Fatalf("unexpected cancelled requestId: %q", cid)
		}
	case <-time.After(time.Second):
		t.Fatal("expected notifications/cancelled after elicitation timeout")
	}
}

func TestStdioFormElicitationWithInterleavedPing(t *testing.T) {
	s := newFixtureServer()
	RegisterTool(s, "ask_stdio", "Ask via stdio elicitation", func(ctx context.Context, _ EmptyStruct) (string, error) {
		ans, err := s.Elicit(ctx, "Approve over stdio?", map[string]any{
			"type":       "object",
			"properties": map[string]any{"approved": map[string]any{"type": "boolean"}},
			"required":   []string{"approved"},
		}, 2*time.Second)
		if err != nil {
			return "", err
		}
		if ans.Accepted() && ans.Content["approved"] == true {
			return "approved_stdio", nil
		}
		return "declined_stdio", nil
	})

	clientInR, clientInW := io.Pipe()
	serverOutR, serverOutW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- s.RunStdio(ctx, clientInR, serverOutW)
	}()

	reader := bufio.NewReader(serverOutR)

	// 1. Initialize with elicitation capability
	_, _ = clientInW.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}}}}` + "\n"))
	initLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(initLine, `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("unexpected stdio init reply: %q (err=%v)", initLine, err)
	}

	// 2. Call ask_stdio -> server emits elicitation/create on stdout
	_, _ = clientInW.Write([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ask_stdio"}}` + "\n"))
	elicitLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("failed reading elicitation request: %v", err)
	}
	var elicitMsg map[string]any
	if err := json.Unmarshal([]byte(elicitLine), &elicitMsg); err != nil || elicitMsg["method"] != "elicitation/create" {
		t.Fatalf("expected elicitation/create on stdout, got: %s", elicitLine)
	}

	// 3. Send an interleaved ping BEFORE answering elicitation -> must not deadlock!
	_, _ = clientInW.Write([]byte(`{"jsonrpc":"2.0","id":99,"method":"ping"}` + "\n"))
	pingLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(pingLine, `"id":99`) {
		t.Fatalf("expected ping response while waiting on elicitation, got: %s (err=%v)", pingLine, err)
	}

	// 4. Answer elicitation/create -> receive tool result!
	replyBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      elicitMsg["id"],
		"result": map[string]any{
			"action":  "accept",
			"content": map[string]any{"approved": true},
		},
	})
	_, _ = clientInW.Write(append(replyBytes, '\n'))

	toolLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(toolLine, "approved_stdio") {
		t.Fatalf("expected approved_stdio tool result, got: %s (err=%v)", toolLine, err)
	}

	_ = clientInW.Close()
	<-doneCh
}
