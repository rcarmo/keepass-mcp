package keepassmcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

func TestMCPFilesExtensionUploadDownloadAndDelete(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "files.kdbx")
	bearer := "files-ext-master-key-2026"

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        kdbxPath,
		CreateIfMissing: true,
		CacheTTL:        time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := vault.WithToken(context.Background(), bearer)
	if _, err := mgr.Authenticate(ctx, bearer); err != nil {
		t.Fatal(err)
	}
	u := "deploy@bastion"
	_, err = mgr.UpsertEntry(ctx, vault.UpsertEntryInput{
		Path:     "keys/tls/ingress/wildcard",
		Kind:     "tls_cert",
		Username: &u,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{Vault: mgr, EnableWebUI: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.StreamableHTTPHandler(umcp.HTTPConfig{
		Host:     "127.0.0.1",
		Endpoint: "/mcp",
	}))
	defer ts.Close()

	modernPost := func(method, mcpName string, body map[string]any) (int, map[string]any) {
		t.Helper()
		rawBody, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(rawBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		if mcpName != "" {
			req.Header.Set("Mcp-Name", mcpName)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var parsed map[string]any
		_ = json.Unmarshal(respBytes, &parsed)
		return resp.StatusCode, parsed
	}

	fileClientMeta := map[string]any{
		"io.modelcontextprotocol/protocolVersion": "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{
			"extensions": map[string]any{
				"io.modelcontextprotocol/files": map[string]any{
					"upload":   map[string]any{},
					"download": map[string]any{},
				},
			},
		},
	}

	// 1. server/discover advertises io.modelcontextprotocol/files
	stDisc, discJSON := modernPost("server/discover", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "server/discover",
		"params": map[string]any{
			"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
		},
	})
	if stDisc != http.StatusOK {
		t.Fatalf("expected 200 on server/discover, got %d: %#v", stDisc, discJSON)
	}
	discCaps := discJSON["result"].(map[string]any)["capabilities"].(map[string]any)
	exts := discCaps["extensions"].(map[string]any)
	if exts["io.modelcontextprotocol/files"] == nil {
		t.Fatalf("expected io.modelcontextprotocol/files in server/discover capabilities: %#v", discCaps)
	}

	// 2. tools/list exposes keepass_upload_attachment & keepass_download_attachment when capabilities declared
	_, listJSON := modernPost("tools/list", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
		"params":  map[string]any{"_meta": fileClientMeta},
	})
	toolsArr := listJSON["result"].(map[string]any)["tools"].([]any)
	foundUp, foundDown := false, false
	for _, it := range toolsArr {
		tm := it.(map[string]any)
		if tm["name"] == "keepass_upload_attachment" {
			foundUp = true
		}
		if tm["name"] == "keepass_download_attachment" {
			foundDown = true
		}
	}
	if !foundUp || !foundDown {
		t.Fatalf("expected upload & download tools visible on 2026-07-28, got up=%v down=%v", foundUp, foundDown)
	}

	// 3. Upload binary attachment via 3-step io.modelcontextprotocol/files flow!
	rawCertBytes := []byte("-----BEGIN CERTIFICATE-----\nMIIB...synthetic-binary-payload...\n-----END CERTIFICATE-----\n")
	sum := sha256.Sum256(rawCertBytes)
	digestB64 := base64.RawURLEncoding.EncodeToString(sum[:])

	uploadArgs := map[string]any{
		"target":          "keys/tls/ingress/wildcard",
		"idempotency_key": "upload-op-001",
		"file": map[string]any{
			"id":       "file-cert-1",
			"name":     "fullchain.pem",
			"mimeType": "application/x-pem-file",
			"size":     len(rawCertBytes),
			"digest": map[string]any{
				"algorithm": "sha-256",
				"value":     digestB64,
			},
		},
	}

	// Step 3a: Initial tools/call -> returns resultType="upload_required" + upload target + requestState
	stInit, initUpJSON := modernPost("tools/call", "keepass_upload_attachment", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta":     fileClientMeta,
			"name":      "keepass_upload_attachment",
			"arguments": uploadArgs,
		},
	})
	if stInit != http.StatusOK {
		t.Fatalf("expected 200 on upload initiate, got %d: %#v", stInit, initUpJSON)
	}
	upRes := initUpJSON["result"].(map[string]any)
	if upRes["resultType"] != "upload_required" {
		t.Fatalf("expected resultType=upload_required, got %#v", upRes)
	}
	reqState := upRes["requestState"].(string)
	uploadTarget := upRes["uploads"].([]any)[0].(map[string]any)
	uploadPath := uploadTarget["path"].(string)
	uploadHeaders := uploadTarget["headers"].(map[string]any)

	// Step 3b: Out-of-band HTTP POST of raw bytes to /mcp/files/upload
	putReq, _ := http.NewRequest(http.MethodPost, ts.URL+uploadPath, bytes.NewReader(rawCertBytes))
	putReq.Header.Set("Authorization", "Bearer "+bearer)
	for hk, hv := range uploadHeaders {
		putReq.Header.Set(hk, hv.(string))
	}
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on binary POST %s, got %d", uploadPath, putResp.StatusCode)
	}

	// Step 3c: Confirm tools/call with requestState -> commits attachment to .kdbx!
	stConf, confJSON := modernPost("tools/call", "keepass_upload_attachment", map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta":        fileClientMeta,
			"name":         "keepass_upload_attachment",
			"arguments":    uploadArgs,
			"requestState": reqState,
		},
	})
	if stConf != http.StatusOK {
		t.Fatalf("expected 200 on upload confirm, got %d: %#v", stConf, confJSON)
	}
	confRes := confJSON["result"].(map[string]any)
	if confRes["resultType"] != "complete" {
		t.Fatalf("expected resultType=complete on confirm, got %#v", confRes)
	}

	// 4. Download attachment out-of-band via keepass_download_attachment -> _meta.downloads!
	_, downJSON := modernPost("tools/call", "keepass_download_attachment", map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta": fileClientMeta,
			"name":  "keepass_download_attachment",
			"arguments": map[string]any{
				"target": "keys/tls/ingress/wildcard",
				"name":   "fullchain.pem",
			},
		},
	})
	downRes := downJSON["result"].(map[string]any)
	// Ensure raw file bytes were NOT placed in model-visible text content!
	contentTxt := downRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(contentTxt, "BEGIN CERTIFICATE") {
		t.Fatal("raw certificate bytes leaked into model-visible content!")
	}
	dlMeta := downRes["_meta"].(map[string]any)["io.modelcontextprotocol/files"].(map[string]any)
	dlTarget := dlMeta["downloads"].([]any)[0].(map[string]any)
	dlPath := dlTarget["path"].(string)
	dlHeaders := dlTarget["headers"].(map[string]any)

	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+dlPath, nil)
	getReq.Header.Set("Authorization", "Bearer "+bearer)
	for hk, hv := range dlHeaders {
		getReq.Header.Set(hk, hv.(string))
	}
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	downloadedBytes, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(downloadedBytes, rawCertBytes) {
		t.Fatalf("downloaded bytes mismatch: status=%d got=%q", getResp.StatusCode, string(downloadedBytes))
	}

	// 5. Remove attachment via keepass_delete_attachment (no file bytes needed)
	stDel, delJSON := modernPost("tools/call", "keepass_delete_attachment", map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta": fileClientMeta,
			"name":  "keepass_delete_attachment",
			"arguments": map[string]any{
				"target": "keys/tls/ingress/wildcard",
				"name":   "fullchain.pem",
			},
		},
	})
	if stDel != http.StatusOK || delJSON["result"].(map[string]any)["resultType"] != "complete" {
		t.Fatalf("delete attachment failed: status=%d %#v", stDel, delJSON)
	}

	remaining, _ := mgr.ListAttachments(ctx, "keys/tls/ingress/wildcard")
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining attachments after delete, got %d", len(remaining))
	}
}
