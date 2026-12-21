package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestStandaloneBinaryInitHTTPWebUIAndStdio(t *testing.T) {
	isolatedDir := t.TempDir()
	binPath := filepath.Join(isolatedDir, "keepass-mcp")
	kdbxPath := filepath.Join(isolatedDir, "isolated.kdbx")
	token := "standalone-bearer-secret-42"

	// 1. Build standalone Go binary
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// 2. Run `keepass-mcp init` from isolatedDir (no source/web files in working dir!)
	initCmd := exec.Command(binPath, "init", "--kdbx", kdbxPath, "--db-name", "Isolated Vault")
	initCmd.Dir = isolatedDir
	initCmd.Stdin = strings.NewReader(token + "\n")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("keepass-mcp init failed: %v\n%s", err, string(out))
	}

	// 3. Test stdio transport
	stdioCmd := exec.Command(binPath, "--kdbx", kdbxPath)
	stdioCmd.Dir = isolatedDir
	stdioCmd.Env = append(stdioCmd.Environ(), "KEEPASS_PASSWORD="+token)
	stdioCmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"keepass_vault_info"}}` + "\n")
	stdioOut, err := stdioCmd.Output()
	if err != nil {
		t.Fatalf("stdio execution failed: %v", err)
	}
	if !strings.Contains(string(stdioOut), "Isolated Vault") {
		t.Fatalf("expected Isolated Vault in stdio output, got: %s", string(stdioOut))
	}

	// 4. Start Streamable HTTP + Embedded Web UI subprocess from isolatedDir
	port := freeTCPPort(t)
	srvCmd := exec.Command(binPath, "--kdbx", kdbxPath, "--http", "--host", "127.0.0.1", "--port", fmt.Sprint(port), "--trust-proxy")
	srvCmd.Dir = isolatedDir
	var srvLogs bytes.Buffer
	srvCmd.Stderr = &srvLogs
	if err := srvCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srvCmd.Process.Signal(syscall.SIGTERM)
		_ = srvCmd.Wait()
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.Get(baseURL + "/healthz")
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Verify embedded /login and /assets/app.js work from isolated binary
	for _, p := range []string{"/login", "/assets/app.js", "/assets/fluent.css"} {
		resp, err := http.Get(baseURL + p)
		if err != nil {
			t.Fatalf("GET %s failed: %v\nlogs:\n%s", p, err, srvLogs.String())
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) < 100 {
			t.Fatalf("GET %s status=%d len=%d", p, resp.StatusCode, len(body))
		}
	}

	// Verify MCP Streamable HTTP endpoint unlocked by Bearer token
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{
		"jsonrpc":"2.0","id":1,"method":"initialize",
		"params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"smoke","version":"1.0"}}
	}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("MCP initialize failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	var initParsed map[string]any
	_ = json.Unmarshal(raw, &initParsed)
	if initParsed["result"] == nil {
		t.Fatalf("missing result in initialize: %s", string(raw))
	}
}
