package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

func TestEmbeddedAssetsLoginEditSaveAndOtpQrAPI(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "webui.kdbx")
	token := "webui-master-secret-99"

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        kdbxPath,
		CreateIfMissing: true,
		CacheTTL:        time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed initial database with the master bearer token
	if _, err := mgr.Authenticate(context.Background(), token); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(mgr, Options{TrustProxy: true})
	if err != nil {
		t.Fatal(err)
	}

	// Change working directory to an empty temp folder to prove 100% embedded asset serving!
	origWD, _ := os.Getwd()
	emptyRunDir := t.TempDir()
	if err := os.Chdir(emptyRunDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	ts := httptest.NewServer(h)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// 1. Embedded /login, /, /assets/app.js, /assets/fluent.css, and favicon all serve from Go binary
	for _, path := range []string{"/login", "/", "/assets/app.js", "/assets/fluent.css", "/assets/favicon.svg", "/favicon.ico"} {
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) < 100 {
			t.Fatalf("GET %s expected 200 non-empty, got status=%d len=%d", path, resp.StatusCode, len(body))
		}
		if path == "/login" && !strings.Contains(string(body), `/assets/favicon.svg`) {
			t.Fatal("index.html missing favicon link")
		}
		if path == "/assets/fluent.css" && !strings.Contains(string(body), "prefers-color-scheme: dark") {
			t.Fatal("fluent.css missing automatic dark mode styles")
		}
	}

	// 2. Unauthenticated /api/entries returns 401
	unauthResp, err := client.Get(ts.URL + "/api/entries")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %d", unauthResp.StatusCode)
	}

	// 3. Login without X-Keepass-UI CSRF header -> 403
	csrfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"token":"`+token+`"}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfResp, _ := client.Do(csrfReq)
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Keepass-UI header, got %d", csrfResp.StatusCode)
	}

	// 4. Login with wrong token -> 401
	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"token":"wrong"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-Keepass-UI", "1")
	badResp, _ := client.Do(badReq)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", badResp.StatusCode)
	}

	// 5. Login with valid Bearer token -> sets HttpOnly cookie & returns overview
	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"token":"`+token+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Keepass-UI", "1")
	loginReq.Header.Set("X-Forwarded-Proto", "http")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d", loginResp.StatusCode)
	}

	// 6. Create an entry with OTP via Web UI API
	createBody := `{
		"path": "logins/github.com/personal",
		"title": "personal",
		"kind": "login",
		"username": "ada",
		"password": "StrongRandomPassword!2026",
		"url": "https://github.com/login",
		"otp_secret": "JBSWY3DPEHPK3PXP",
		"tags": ["personal", "otp"]
	}`
	saveReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/entries", bytes.NewBufferString(createBody))
	saveReq.Header.Set("Content-Type", "application/json")
	saveReq.Header.Set("X-Keepass-UI", "1")
	saveResp, err := client.Do(saveReq)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Created bool              `json:"created"`
		Entry   vault.EntryDetail `json:"entry"`
	}
	_ = json.NewDecoder(saveResp.Body).Decode(&saved)
	_ = saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK || !saved.Created || saved.Entry.UUID == "" {
		t.Fatalf("expected entry created, got status=%d %#v", saveResp.StatusCode, saved)
	}

	// 7. Fetch OTP with ?qr=1 for the Preact <OtpQrCode /> component
	otpResp, err := client.Get(ts.URL + "/api/entries/" + saved.Entry.UUID + "/otp?qr=1")
	if err != nil {
		t.Fatal(err)
	}
	var otpData vault.OTPCodeResult
	_ = json.NewDecoder(otpResp.Body).Decode(&otpData)
	_ = otpResp.Body.Close()
	if otpResp.StatusCode != http.StatusOK || len(otpData.Code) != 6 || !strings.HasPrefix(otpData.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("expected OTP + otpauth_uri for QR code, got status=%d %#v", otpResp.StatusCode, otpData)
	}

	// 8. Logout invalidates session
	logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/logout", nil)
	logoutReq.Header.Set("X-Keepass-UI", "1")
	logoutResp, _ := client.Do(logoutReq)
	_ = logoutResp.Body.Close()

	afterLogout, _ := client.Get(ts.URL + "/api/entries")
	_ = afterLogout.Body.Close()
	if afterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLogout.StatusCode)
	}
}
