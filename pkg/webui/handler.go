package webui

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

//go:embed dist/*
var embeddedDist embed.FS

const (
	sessionCookieName = "keepass_mcp_session"
	maxAPIBodyBytes   = 8 * 1024 * 1024
)

// Options configures the embedded Preact Web UI handler.
type Options struct {
	SessionTTL    time.Duration
	TrustProxy    bool
	OnVaultMutate func(entryUUID string)
}

type uiSession struct {
	sealedToken []byte
	principal   string
	expiresAt   time.Time
}

// Handler serves the embedded Preact Fluent Web UI (/login, /, /assets/*), /healthz, and /api/*.
type Handler struct {
	mgr     *vault.Manager
	opts    Options
	distSub fs.FS
	aead    cipher.AEAD

	mu       sync.Mutex
	sessions map[string]*uiSession
}

// NewHandler creates a new embedded Web UI & REST API handler backed by mgr.
func NewHandler(mgr *vault.Manager, opts Options) (*Handler, error) {
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = 8 * time.Hour
	}
	sub, err := fs.Sub(embeddedDist, "dist")
	if err != nil {
		return nil, fmt.Errorf("open embedded webui dist: %w", err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Handler{
		mgr:      mgr,
		opts:     opts,
		distSub:  sub,
		aead:     gcm,
		sessions: make(map[string]*uiSession),
	}, nil
}

func (h *Handler) sealToken(token string) ([]byte, error) {
	nonce := make([]byte, h.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return h.aead.Seal(nonce, nonce, []byte(token), nil), nil
}

func (h *Handler) openToken(sealed []byte) (string, error) {
	ns := h.aead.NonceSize()
	if len(sealed) < ns {
		return "", errors.New("invalid session payload")
	}
	plain, err := h.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ServeHTTP routes /healthz, /login, /, /assets/*, and /api/*.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w)
	p := r.URL.Path
	if p == "" {
		p = "/"
	}

	switch {
	case p == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "ok",
			"service":   "keepass-mcp",
			"read_only": h.mgr.Config().ReadOnly,
		})
		return

	case strings.HasPrefix(p, "/api/"):
		h.serveAPI(w, r)
		return

	case strings.HasPrefix(p, "/assets/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		assetName := strings.TrimPrefix(p, "/assets/")
		h.serveEmbeddedAsset(w, r, assetName)
		return

	case (p == "/favicon.svg" || p == "/favicon.ico") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.serveEmbeddedAsset(w, r, "favicon.svg")
		return

	case (p == "/" || p == "/login") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.serveIndexHTML(w, r)
		return

	default:
		http.NotFound(w, r)
	}
}

func applySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
}

func (h *Handler) serveIndexHTML(w http.ResponseWriter, _ *http.Request) {
	raw, err := fs.ReadFile(h.distSub, "index.html")
	if err != nil {
		http.Error(w, "embedded index.html missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (h *Handler) serveEmbeddedAsset(w http.ResponseWriter, _ *http.Request, name string) {
	if strings.Contains(name, "..") || strings.Contains(name, "/") {
		http.NotFound(w, nil)
		return
	}
	raw, err := fs.ReadFile(h.distSub, name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	switch {
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	case strings.HasSuffix(name, ".png"):
		w.Header().Set("Content-Type", "image/png")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (h *Handler) serveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	// Auth endpoints
	switch r.URL.Path {
	case "/api/auth/session":
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		tok, principal, ok := h.resolveRequestAuth(r)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
			return
		}
		ctx := vault.WithToken(r.Context(), tok)
		ov, err := h.mgr.Overview(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"principal":     principal,
			"overview":      ov,
		})
		return

	case "/api/auth/login":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Keepass-UI") != "1" {
			writeAPIError(w, http.StatusForbidden, "missing X-Keepass-UI header")
			return
		}
		var payload struct {
			Token string `json:"token"`
		}
		if err := decodeJSONBody(w, r, &payload); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.TrimSpace(payload.Token) == "" {
			writeAPIError(w, http.StatusUnauthorized, "Bearer token is required")
			return
		}
		principal, err := h.mgr.Authenticate(r.Context(), payload.Token)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		sid, err := h.createSession(payload.Token, principal)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to create session")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    sid,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   h.isSecureRequest(r),
			MaxAge:   int(h.opts.SessionTTL.Seconds()),
		})
		ov, err := h.mgr.Overview(vault.WithToken(r.Context(), payload.Token))
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"principal":     principal,
			"overview":      ov,
		})
		return

	case "/api/auth/logout":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			h.deleteSession(c.Value)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   h.isSecureRequest(r),
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// CSRF protection for mutating browser requests
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Authorization") == "" {
		if r.Header.Get("X-Keepass-UI") != "1" {
			writeAPIError(w, http.StatusForbidden, "missing X-Keepass-UI header")
			return
		}
	}

	tok, _, ok := h.resolveRequestAuth(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ctx := vault.WithToken(r.Context(), tok)

	switch {
	case r.URL.Path == "/api/vault" && r.Method == http.MethodGet:
		ov, err := h.mgr.Overview(ctx)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ov)

	case r.URL.Path == "/api/groups" && r.Method == http.MethodGet:
		incRB := r.URL.Query().Get("include_recycle_bin") == "1" || r.URL.Query().Get("include_recycle_bin") == "true"
		groups, err := h.mgr.ListGroups(ctx, r.URL.Query().Get("path"), 0, incRB)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"groups": groups})

	case r.URL.Path == "/api/groups" && r.Method == http.MethodPost:
		var in vault.ManageGroupInput
		if err := decodeJSONBody(w, r, &in); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		grp, err := h.mgr.ManageGroup(ctx, in)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		h.notifyMutate("")
		writeJSON(w, http.StatusOK, map[string]any{"group": grp})

	case r.URL.Path == "/api/entries" && r.Method == http.MethodGet:
		q := r.URL.Query()
		sq := vault.SearchQuery{
			Query:             q.Get("query"),
			PathPrefix:        q.Get("path_prefix"),
			Kind:              q.Get("kind"),
			URL:               q.Get("url"),
			Username:          q.Get("username"),
			SearchNotes:       q.Get("search_notes") == "1" || q.Get("search_notes") == "true",
			IncludeRecycleBin: q.Get("include_recycle_bin") == "1" || q.Get("include_recycle_bin") == "true",
		}
		if tag := strings.TrimSpace(q.Get("tag")); tag != "" {
			sq.Tags = []string{tag}
		}
		if rawOTP := q.Get("has_otp"); rawOTP == "true" || rawOTP == "1" {
			v := true
			sq.HasOTP = &v
		} else if rawOTP == "false" || rawOTP == "0" {
			v := false
			sq.HasOTP = &v
		}
		if lim, err := strconv.Atoi(q.Get("limit")); err == nil && lim > 0 {
			sq.Limit = lim
		}
		entries, err := h.mgr.Search(ctx, sq)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries})

	case r.URL.Path == "/api/entries" && r.Method == http.MethodPost:
		var in vault.UpsertEntryInput
		if err := decodeJSONBody(w, r, &in); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := h.mgr.UpsertEntry(ctx, in)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		h.notifyMutate(res.Entry.UUID)
		writeJSON(w, http.StatusOK, res)

	case strings.HasPrefix(r.URL.Path, "/api/entries/"):
		h.serveEntrySubroute(w, r, ctx)

	case r.URL.Path == "/api/generate" && r.Method == http.MethodPost:
		var opts vault.GenerateOptions
		if err := decodeJSONBody(w, r, &opts); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		gen, err := vault.GenerateSecret(opts)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, gen)

	case r.URL.Path == "/api/audit" && r.Method == http.MethodGet:
		rep, err := h.mgr.Audit(ctx, r.URL.Query().Get("path_prefix"), 30)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)

	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) serveEntrySubroute(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	tail := strings.TrimPrefix(r.URL.Path, "/api/entries/")
	parts := strings.Split(tail, "/")
	target, _ := url.PathUnescape(parts[0])
	if target == "" {
		http.NotFound(w, r)
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			incSecrets := r.URL.Query().Get("include_secrets") == "1" || r.URL.Query().Get("include_secrets") == "true"
			incHistory := r.URL.Query().Get("include_history") == "1" || r.URL.Query().Get("include_history") == "true"
			entry, err := h.mgr.GetEntry(ctx, target, incSecrets, incHistory)
			if err != nil {
				writeVaultError(w, err)
				return
			}
			resp := map[string]any{"entry": entry}
			if entry.Kind == "ssh_key" || entry.Kind == "tls_cert" || entry.Kind == "gpg_key" || entry.Kind == "age_key" {
				if ki, kErr := h.mgr.InspectKey(ctx, entry.UUID); kErr == nil {
					resp["key_inspection"] = ki.Inspection
				}
			}
			writeJSON(w, http.StatusOK, resp)
		case http.MethodDelete:
			perm := r.URL.Query().Get("permanent") == "1" || r.URL.Query().Get("permanent") == "true"
			res, err := h.mgr.DeleteEntry(ctx, target, perm, false)
			if err != nil {
				writeVaultError(w, err)
				return
			}
			h.notifyMutate(res.UUID)
			writeJSON(w, http.StatusOK, res)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}

	switch parts[1] {
	case "secret":
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		field := r.URL.Query().Get("field")
		var histIdx *int
		if hStr := r.URL.Query().Get("history_index"); hStr != "" {
			idx, err := strconv.Atoi(hStr)
			if err != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid history_index")
				return
			}
			histIdx = &idx
		}
		sec, err := h.mgr.GetSecret(ctx, target, field, histIdx)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sec)

	case "otp":
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		includeQR := r.URL.Query().Get("qr") == "1" || r.URL.Query().Get("qr") == "true"
		otp, err := h.mgr.GetOTP(ctx, target, includeQR, time.Now())
		if err != nil {
			writeVaultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, otp)

	case "rotate":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var in vault.RotateSecretInput
		if err := decodeJSONBody(w, r, &in); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		in.Target = target
		res, err := h.mgr.RotateSecret(ctx, in)
		if err != nil {
			writeVaultError(w, err)
			return
		}
		h.notifyMutate(res.UUID)
		writeJSON(w, http.StatusOK, res)

	case "attachments":
		if len(parts) == 2 && r.Method == http.MethodPost {
			var in vault.PutAttachmentInput
			if err := decodeJSONBody(w, r, &in); err != nil {
				writeAPIError(w, http.StatusBadRequest, err.Error())
				return
			}
			in.Target = target
			att, err := h.mgr.PutAttachment(ctx, in)
			if err != nil {
				writeVaultError(w, err)
				return
			}
			h.notifyMutate(target)
			writeJSON(w, http.StatusOK, map[string]any{"attachment": att})
			return
		}
		if len(parts) == 3 {
			attName, _ := url.PathUnescape(parts[2])
			switch r.Method {
			case http.MethodGet:
				att, err := h.mgr.GetAttachment(ctx, target, attName, true)
				if err != nil {
					writeVaultError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, att)
			case http.MethodDelete:
				if err := h.mgr.DeleteAttachment(ctx, target, attName, false); err != nil {
					writeVaultError(w, err)
					return
				}
				h.notifyMutate(target)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}
		http.NotFound(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) createSession(token, principal string) (string, error) {
	sealed, err := h.sealToken(token)
	if err != nil {
		return "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := hex.EncodeToString(raw[:])
	now := time.Now()

	h.mu.Lock()
	for k, v := range h.sessions {
		if now.After(v.expiresAt) {
			delete(h.sessions, k)
		}
	}
	h.sessions[sid] = &uiSession{
		sealedToken: sealed,
		principal:   principal,
		expiresAt:   now.Add(h.opts.SessionTTL),
	}
	h.mu.Unlock()
	return sid, nil
}

func (h *Handler) deleteSession(sid string) {
	h.mu.Lock()
	delete(h.sessions, sid)
	h.mu.Unlock()
}

func (h *Handler) resolveRequestAuth(r *http.Request) (token string, principal string, ok bool) {
	// 1. Direct Authorization: Bearer <token>
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if tok != "" {
			p, err := h.mgr.Authenticate(r.Context(), tok)
			if err == nil {
				return tok, p, true
			}
		}
		return "", "", false
	}

	// 2. Encrypted HttpOnly session cookie
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", "", false
	}
	now := time.Now()
	h.mu.Lock()
	sess, exists := h.sessions[c.Value]
	if !exists || now.After(sess.expiresAt) {
		delete(h.sessions, c.Value)
		h.mu.Unlock()
		return "", "", false
	}
	sess.expiresAt = now.Add(h.opts.SessionTTL)
	sealedCopy := append([]byte(nil), sess.sealedToken...)
	pName := sess.principal
	h.mu.Unlock()

	token, err = h.openToken(sealedCopy)
	if err != nil {
		return "", "", false
	}
	if _, err := h.mgr.Authenticate(r.Context(), token); err != nil {
		h.deleteSession(c.Value)
		return "", "", false
	}
	return token, pName, true
}

func (h *Handler) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if h.opts.TrustProxy && strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https") {
		return true
	}
	return false
}

func (h *Handler) notifyMutate(uuid string) {
	if h.opts.OnVaultMutate != nil {
		h.opts.OnVaultMutate(uuid)
	}
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)
	defer limited.Close()
	body, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("request body too large or unreadable")
	}
	if len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeVaultError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vault.ErrUnauthorized), errors.Is(err, vault.ErrMissingToken):
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeAPIError(w, http.StatusUnauthorized, "Invalid Bearer token for KeePass database")
	case errors.Is(err, vault.ErrReadOnly):
		writeAPIError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, vault.ErrNotFound), errors.Is(err, vault.ErrDatabaseNotFound):
		writeAPIError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, vault.ErrConflict), errors.Is(err, vault.ErrAmbiguousTarget):
		writeAPIError(w, http.StatusConflict, err.Error())
	default:
		writeAPIError(w, http.StatusBadRequest, err.Error())
	}
}
