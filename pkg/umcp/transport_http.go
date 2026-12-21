package umcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HTTPConfig configures the Streamable HTTP or Legacy SSE listener.
type HTTPConfig struct {
	Host            string
	Port            int
	Endpoint        string
	AllowedOrigins  []string
	MaxRequestBytes int64
	TrustProxy      bool
}

func (c *HTTPConfig) withDefaults() HTTPConfig {
	out := *c
	if out.Host == "" {
		out.Host = "127.0.0.1"
	}
	if out.Endpoint == "" {
		out.Endpoint = "/mcp"
	}
	if !strings.HasPrefix(out.Endpoint, "/") {
		out.Endpoint = "/" + out.Endpoint
	}
	if out.MaxRequestBytes <= 0 {
		out.MaxRequestBytes = 4 * 1024 * 1024
	}
	return out
}

type httpSession struct {
	id                 string
	principal          string
	protocolVersion    string
	createdAt          time.Time
	lastSeen           time.Time
	streamOpen         bool
	streamQueue        chan []byte
	streamDisconnect   chan struct{}
	events             *SSEEventStore
	clientCapabilities map[string]any
}

type legacySSESession struct {
	id              string
	principal       string
	protocolVersion string
	queue           chan []byte
	disconnect      chan struct{}
}

func newRandomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) newEventStore() *SSEEventStore {
	if s.EventStoreMaxEvents <= 0 || s.EventStoreMaxBytes <= 0 || s.EventStoreTTL <= 0 {
		return nil
	}
	return NewSSEEventStore(s.EventStoreMaxEvents, s.EventStoreMaxBytes, s.EventStoreTTL)
}

func disconnectStreamLocked(sess *httpSession) {
	if sess.streamDisconnect != nil {
		select {
		case <-sess.streamDisconnect:
		default:
			close(sess.streamDisconnect)
		}
	}
	sess.streamOpen = false
}

func (s *Server) expireHTTPSessionsLocked(now time.Time) {
	if s.SessionTTL <= 0 {
		return
	}
	var expired []string
	for sid, sess := range s.httpSessions {
		if now.Sub(sess.lastSeen) > s.SessionTTL {
			expired = append(expired, sid)
		}
	}
	for _, sid := range expired {
		sess := s.httpSessions[sid]
		delete(s.httpSessions, sid)
		disconnectStreamLocked(sess)
		s.cancelAllSessionElicitations(sid)
		s.subMu.Lock()
		delete(s.sessionSubscriptions, sid)
		s.subMu.Unlock()
	}
}

func (s *Server) pushStreamableHTTPSessionMessage(sessionID string, payloadText string) bool {
	now := time.Now()
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	s.expireHTTPSessionsLocked(now)
	sess := s.httpSessions[sessionID]
	if sess == nil || !sess.streamOpen || sess.streamQueue == nil {
		return false
	}
	var encoded []byte
	if sess.events != nil {
		encoded = sess.events.Append(payloadText, now)
	} else {
		encoded = []byte(fmt.Sprintf("event: message\ndata: %s\n\n", payloadText))
	}
	select {
	case sess.streamQueue <- encoded:
		return true
	default:
		disconnectStreamLocked(sess)
		return true
	}
}

func (s *Server) pushHTTPNotification(payloadText string, targetSessions []string) {
	now := time.Now()
	s.httpMu.Lock()
	s.expireHTTPSessionsLocked(now)
	for sid, sess := range s.httpSessions {
		if targetSessions != nil && !slices.Contains(targetSessions, sid) {
			continue
		}
		var encoded []byte
		if sess.events != nil {
			encoded = sess.events.Append(payloadText, now)
		} else {
			encoded = []byte(fmt.Sprintf("event: message\ndata: %s\n\n", payloadText))
		}
		if sess.streamOpen && sess.streamQueue != nil {
			select {
			case sess.streamQueue <- encoded:
			default:
				// Queue overflow: disconnect stream so client reconnects and replays from store, matching umcp!
				disconnectStreamLocked(sess)
			}
		}
	}
	for sid, sseSess := range s.sseSessions {
		if targetSessions != nil && !slices.Contains(targetSessions, sid) {
			continue
		}
		encoded := []byte(fmt.Sprintf("event: message\ndata: %s\n\n", payloadText))
		select {
		case sseSess.queue <- encoded:
		default:
		}
	}
	s.httpMu.Unlock()
}

// StreamableHTTPHandler returns an http.Handler implementing the MCP Streamable HTTP specification
// and rcarmo/umcp's session, replay, security, and CORS contract.
func (s *Server) StreamableHTTPHandler(cfg HTTPConfig) http.Handler {
	cfg = cfg.withDefaults()
	trustProxy := cfg.TrustProxy || s.TrustProxyHeaders
	localBind := cfg.Host == "127.0.0.1" || cfg.Host == "localhost" || cfg.Host == "::1"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHeader := r.Header.Get("Origin")
		allowedOrigin := resolveAllowedOrigin(r, cfg.AllowedOrigins, localBind, trustProxy)

		if hasBadSingletonHeaders(r) {
			writeEmpty(w, http.StatusBadRequest, allowedOrigin, nil)
			return
		}
		if originHeader != "" && allowedOrigin == "" {
			writeEmpty(w, http.StatusForbidden, "", nil)
			return
		}

		reqPath := r.URL.Path
		if reqPath == "" {
			reqPath = "/"
		}

		// Route child transfer paths under cfg.Endpoint (e.g. /mcp/files/upload, /mcp/files/download)
		endpointPrefix := strings.TrimRight(cfg.Endpoint, "/") + "/"
		if s.HTTPBodyRoute != nil && strings.HasPrefix(reqPath, endpointPrefix) {
			subPath := "/" + strings.TrimPrefix(reqPath, endpointPrefix)
			if s.HTTPBodyRoute.Match != nil && s.HTTPBodyRoute.Match(subPath) {
				applyCORSHeaders(w, allowedOrigin)
				s.HTTPBodyRoute.Handle(r.Context(), w, r, subPath)
				return
			}
		}

		if reqPath != cfg.Endpoint {
			s.serveAuxiliaryRoute(w, r, cfg.MaxRequestBytes, allowedOrigin, trustProxy)
			return
		}

		switch r.Method {
		case http.MethodOptions:
			if originHeader == "" {
				writeMethodNotAllowed(w, "GET, POST, DELETE, OPTIONS", allowedOrigin)
				return
			}
			writeEmpty(w, http.StatusNoContent, allowedOrigin, map[string]string{
				"Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
				"Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Session-Id, Last-Event-ID, Authorization",
			})
		case http.MethodGet:
			s.handleStreamableGET(w, r, allowedOrigin, trustProxy)
		case http.MethodDelete:
			s.handleStreamableDELETE(w, r, cfg.MaxRequestBytes, allowedOrigin, trustProxy)
		case http.MethodPost:
			s.handleStreamablePOST(w, r, cfg.MaxRequestBytes, allowedOrigin, trustProxy)
		default:
			writeMethodNotAllowed(w, "GET, POST, DELETE, OPTIONS", allowedOrigin)
		}
	})
}

func (s *Server) serveAuxiliaryRoute(w http.ResponseWriter, r *http.Request, maxBytes int64, origin string, trustProxy bool) {
	if s.FallbackHTTPHandler != nil {
		s.FallbackHTTPHandler.ServeHTTP(w, r)
		return
	}
	if s.HTTPRouteFunc == nil {
		writeMethodNotAllowed(w, "GET, POST, DELETE, OPTIONS", origin)
		return
	}
	body, status := readBoundedBody(w, r, maxBytes)
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}
	resp, err := s.HTTPRouteFunc(r.Context(), r.Method, r.URL.Path, lowerHeaders(r.Header), body, clientPeer(r, trustProxy))
	if err != nil {
		s.Logger.Error("auxiliary HTTP route failed", "method", r.Method, "path", r.URL.Path, "err", err)
		writeEmpty(w, http.StatusInternalServerError, origin, nil)
		return
	}
	if resp == nil {
		writeEmpty(w, http.StatusNotFound, origin, nil)
		return
	}
	writeCustomResponse(w, resp, origin)
}

func (s *Server) authenticateHTTP(r *http.Request, trustProxy bool) (*Principal, context.Context, int) {
	if s.AuthenticateFunc == nil {
		return &Principal{Name: "anonymous"}, r.Context(), 0
	}
	principal, enrichedCtx, err := s.AuthenticateFunc(r.Context(), r.Method, r.URL.Path, lowerHeaders(r.Header), clientPeer(r, trustProxy))
	if err != nil {
		s.Logger.Error("HTTP authentication hook error", "method", r.Method, "path", r.URL.Path, "err", SanitizeLogData(err.Error()))
		return nil, r.Context(), http.StatusInternalServerError
	}
	if enrichedCtx == nil {
		enrichedCtx = r.Context()
	}
	if principal == nil || principal.Name == "" {
		return nil, enrichedCtx, http.StatusUnauthorized
	}
	return principal, enrichedCtx, 0
}

func (s *Server) authorizeHTTP(ctx context.Context, principal *Principal, rpcMethod, toolName string) (bool, int) {
	if s.AuthorizeFunc == nil {
		return true, 0
	}
	ok, err := s.AuthorizeFunc(ctx, principal, rpcMethod, toolName)
	if err != nil {
		s.Logger.Error("HTTP authorization hook error", "rpc_method", rpcMethod, "tool", toolName, "err", err)
		return false, http.StatusInternalServerError
	}
	return ok, 0
}

func (s *Server) wwwAuthenticateHeader() string {
	if s.WWWAuthenticateChallengeFunc != nil {
		return s.WWWAuthenticateChallengeFunc()
	}
	return "Bearer"
}

func (s *Server) validateSession(
	w http.ResponseWriter,
	r *http.Request,
	principal *Principal,
	protocolVersion *string,
	required bool,
	origin string,
) (string, *httpSession, bool) {
	sid := r.Header.Get("Mcp-Session-Id")
	if sid == "" {
		if required {
			writeEmpty(w, http.StatusBadRequest, origin, nil)
			return "", nil, false
		}
		return "", nil, true
	}
	now := time.Now()
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	s.expireHTTPSessionsLocked(now)
	sess, exists := s.httpSessions[sid]
	if !exists {
		writeEmpty(w, http.StatusNotFound, origin, nil)
		return "", nil, false
	}
	if sess.principal != principal.Name {
		writeEmpty(w, http.StatusForbidden, origin, nil)
		return "", nil, false
	}
	if protocolVersion != nil && sess.protocolVersion != *protocolVersion {
		writeJSON(w, http.StatusBadRequest, ProtocolVersionError(protocolVersion), origin, nil)
		return "", nil, false
	}
	sess.lastSeen = now
	return sid, sess, true
}

func (s *Server) createSession(w http.ResponseWriter, principal *Principal, protocolVersion string, origin string, clientCapabilities map[string]any) (string, bool) {
	now := time.Now()
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	s.expireHTTPSessionsLocked(now)
	if len(s.httpSessions) >= s.MaxSessions {
		writeEmpty(w, http.StatusServiceUnavailable, origin, nil)
		return "", false
	}
	sid := newRandomUUIDv4()
	s.httpSessions[sid] = &httpSession{
		id:                 sid,
		principal:          principal.Name,
		protocolVersion:    protocolVersion,
		createdAt:          now,
		lastSeen:           now,
		events:             s.newEventStore(),
		clientCapabilities: clientCapabilities,
	}
	return sid, true
}

func (s *Server) handleStreamableGET(w http.ResponseWriter, r *http.Request, origin string, trustProxy bool) {
	if !mediaAccepts(r.Header.Get("Accept"), "text/event-stream") {
		writeEmpty(w, http.StatusNotAcceptable, origin, nil)
		return
	}
	var versionPtr *string
	if rawVer := r.Header.Get("MCP-Protocol-Version"); rawVer != "" {
		if !IsSupportedProtocolVersion(rawVer) {
			writeJSON(w, http.StatusBadRequest, ProtocolVersionError(&rawVer), origin, nil)
			return
		}
		versionPtr = &rawVer
	}

	principal, _, status := s.authenticateHTTP(r, trustProxy)
	if status == http.StatusUnauthorized {
		writeEmpty(w, http.StatusUnauthorized, origin, map[string]string{"WWW-Authenticate": s.wwwAuthenticateHeader()})
		return
	}
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}

	sid, sess, ok := s.validateSession(w, r, principal, versionPtr, true, origin)
	if !ok || sess == nil {
		return
	}

	flusher, canFlush := w.(http.Flusher)
	if !canFlush {
		writeEmpty(w, http.StatusInternalServerError, origin, nil)
		return
	}

	lastEventID := r.Header.Get("Last-Event-ID")
	now := time.Now()

	s.httpMu.Lock()
	current, stillThere := s.httpSessions[sid]
	if !stillThere || current != sess {
		s.httpMu.Unlock()
		writeEmpty(w, http.StatusNotFound, origin, nil)
		return
	}
	opening, resumed := s.prepareStreamOpeningLocked(sess, sid, lastEventID, now)
	if sess.streamOpen {
		if !resumed {
			s.httpMu.Unlock()
			writeEmpty(w, http.StatusConflict, origin, nil)
			return
		}
		disconnectStreamLocked(sess)
	}
	queue := make(chan []byte, 128)
	disc := make(chan struct{})
	sess.streamQueue = queue
	sess.streamDisconnect = disc
	sess.streamOpen = true
	s.httpMu.Unlock()

	defer func() {
		s.httpMu.Lock()
		if cur, exists := s.httpSessions[sid]; exists && cur == sess && sess.streamQueue == queue {
			sess.streamOpen = false
			sess.lastSeen = time.Now()
		}
		s.httpMu.Unlock()
	}()

	// Disable any HTTP server WriteTimeout for this long-lived SSE stream (important behind Caddy!).
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	applyCORSHeaders(w, origin)
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write(append([]byte(": connected\n\n"), opening...)); err != nil {
		return
	}
	flusher.Flush()

	keepalive := s.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	ticker := time.NewTicker(keepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-disc:
			return
		case payload := <-queue:
			if _, err := w.Write(payload); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
		s.httpMu.Lock()
		if cur, exists := s.httpSessions[sid]; !exists || cur != sess {
			s.httpMu.Unlock()
			return
		}
		sess.lastSeen = time.Now()
		s.httpMu.Unlock()
	}
}

func (s *Server) prepareStreamOpeningLocked(sess *httpSession, sessionID, lastEventID string, now time.Time) ([]byte, bool) {
	if sess.events == nil {
		return nil, false
	}
	if lastEventID != "" {
		events, lost, matched := sess.events.ReplayAfter(lastEventID, now)
		if matched {
			if lost {
				s.Logger.Warn("SSE replay lost older events", "session_id", sessionID, "last_event_id", lastEventID)
			}
			var out []byte
			for _, ev := range events {
				out = append(out, ev...)
			}
			return out, true
		}
	}
	if ProtocolVersionAtLeast(sess.protocolVersion, "2025-11-25") {
		return sess.events.PrimingEvent(s.StreamableHTTPRetryMs), false
	}
	return nil, false
}

func (s *Server) handleStreamableDELETE(w http.ResponseWriter, r *http.Request, maxBytes int64, origin string, trustProxy bool) {
	if _, status := readBoundedBody(w, r, maxBytes); status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}
	var versionPtr *string
	if rawVer := r.Header.Get("MCP-Protocol-Version"); rawVer != "" {
		if !IsSupportedProtocolVersion(rawVer) {
			writeJSON(w, http.StatusBadRequest, ProtocolVersionError(&rawVer), origin, nil)
			return
		}
		versionPtr = &rawVer
	}

	principal, _, status := s.authenticateHTTP(r, trustProxy)
	if status == http.StatusUnauthorized {
		writeEmpty(w, http.StatusUnauthorized, origin, map[string]string{"WWW-Authenticate": s.wwwAuthenticateHeader()})
		return
	}
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}

	sid, sess, ok := s.validateSession(w, r, principal, versionPtr, true, origin)
	if !ok || sess == nil {
		return
	}

	s.httpMu.Lock()
	if cur, exists := s.httpSessions[sid]; !exists || cur != sess {
		s.httpMu.Unlock()
		writeEmpty(w, http.StatusNotFound, origin, nil)
		return
	}
	delete(s.httpSessions, sid)
	disconnectStreamLocked(sess)
	s.httpMu.Unlock()

	s.cancelAllSessionElicitations(sid)
	s.subMu.Lock()
	delete(s.sessionSubscriptions, sid)
	s.subMu.Unlock()

	writeEmpty(w, http.StatusOK, origin, nil)
}

func (s *Server) handleStreamablePOST(w http.ResponseWriter, r *http.Request, maxBytes int64, origin string, trustProxy bool) {
	body, status := readBoundedBody(w, r, maxBytes)
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}
	if !contentTypeIsJSON(r.Header.Get("Content-Type")) {
		writeEmpty(w, http.StatusUnsupportedMediaType, origin, nil)
		return
	}
	if !mediaAccepts(r.Header.Get("Accept"), "application/json") {
		writeEmpty(w, http.StatusNotAcceptable, origin, nil)
		return
	}

	principal, enrichedCtx, authStatus := s.authenticateHTTP(r, trustProxy)
	if authStatus == http.StatusUnauthorized {
		writeEmpty(w, http.StatusUnauthorized, origin, map[string]string{"WWW-Authenticate": s.wwwAuthenticateHeader()})
		return
	}
	if authStatus != 0 {
		writeEmpty(w, authStatus, origin, nil)
		return
	}

	var rawAny any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&rawAny); err != nil || dec.More() {
		writeJSON(w, http.StatusOK, createErrorResponse(nil, ErrCodeParseError, "Parse error", nil), origin, nil)
		return
	}
	reqMap, isObj := rawAny.(map[string]any)
	if !isObj {
		writeJSON(w, http.StatusOK, createErrorResponse(nil, ErrCodeInvalidRequest, "Invalid Request", nil), origin, nil)
		return
	}

	rpcMethod, hasMethod := reqMap["method"].(string)
	paramsMap, _ := reqMap["params"].(map[string]any)
	rawVer := r.Header.Get("MCP-Protocol-Version")
	var versionPtr *string
	if rawVer != "" {
		versionPtr = &rawVer
	}

	// Stateless MCP 2026-07-28 path (required for io.modelcontextprotocol/files)
	if s.isModern2026Request(r, paramsMap) {
		if rpcErr := s.validateModern2026Request(r, reqMap, paramsMap); rpcErr != nil {
			writeJSON(w, http.StatusBadRequest, createErrorResponse(reqMap["id"], rpcErr.Code, rpcErr.Message, rpcErr.Data), origin, nil)
			return
		}
		var toolName string
		if rpcMethod == "tools/call" && paramsMap != nil {
			toolName, _ = paramsMap["name"].(string)
		}
		authorized, authzStatus := s.authorizeHTTP(enrichedCtx, principal, rpcMethod, toolName)
		if authzStatus != 0 {
			writeEmpty(w, authzStatus, origin, nil)
			return
		}
		if !authorized {
			writeEmpty(w, http.StatusForbidden, origin, nil)
			return
		}
		rc := RequestContext{
			Transport:       "streamable-http",
			ProtocolVersion: StatelessProtocolVersion,
			Principal:       principal.Name,
			Peer:            clientPeer(r, trustProxy),
			Path:            r.URL.Path,
			Headers:         lowerHeaders(r.Header),
		}
		resp := s.ProcessRequest(enrichedCtx, body, rc)
		if resp == nil {
			writeEmpty(w, http.StatusAccepted, origin, nil)
			return
		}
		if resMap, ok := resp["result"].(map[string]any); ok {
			if _, hasRT := resMap["resultType"]; !hasRT && rpcMethod == "tools/call" {
				resMap["resultType"] = "complete"
			}
		}
		writeJSON(w, http.StatusOK, resp, origin, nil)
		return
	}

	if rpcMethod != "initialize" && versionPtr != nil && !IsSupportedProtocolVersion(*versionPtr) {
		writeJSON(w, http.StatusBadRequest, ProtocolVersionError(versionPtr), origin, nil)
		return
	}
	if rpcMethod == "initialize" && r.Header.Get("Mcp-Session-Id") != "" {
		writeEmpty(w, http.StatusBadRequest, origin, nil)
		return
	}

	var sessionID string
	negotiatedVersion := rawVer
	if rpcMethod != "initialize" {
		sid, sess, ok := s.validateSession(w, r, principal, versionPtr, false, origin)
		if !ok {
			return
		}
		if sess != nil {
			sessionID = sid
			negotiatedVersion = sess.protocolVersion
		} else if negotiatedVersion == "" {
			negotiatedVersion = HTTPDefaultProtocolVersion
		}
	}

	_, hasID := reqMap["id"]
	isClientResponse := !hasMethod && hasID && isValidJSONRPCResponse(reqMap)
	isNotification := hasMethod && !hasID
	if isClientResponse {
		s.resolveElicitation(sessionID, reqMap)
		writeEmpty(w, http.StatusAccepted, origin, nil)
		return
	}

	var toolName string
	if rpcMethod == "tools/call" {
		if pm, ok := reqMap["params"].(map[string]any); ok {
			toolName, _ = pm["name"].(string)
		}
	}
	authorized, authzStatus := s.authorizeHTTP(enrichedCtx, principal, rpcMethod, toolName)
	if authzStatus != 0 {
		writeEmpty(w, authzStatus, origin, nil)
		return
	}
	if !authorized {
		var extra map[string]string
		if s.ForbiddenChallengeFunc != nil {
			if ch := s.ForbiddenChallengeFunc(principal); ch != "" {
				extra = map[string]string{"WWW-Authenticate": ch}
			}
		}
		writeEmpty(w, http.StatusForbidden, origin, extra)
		return
	}

	rc := RequestContext{
		Transport:       "streamable-http",
		ProtocolVersion: negotiatedVersion,
		SessionID:       sessionID,
		Principal:       principal.Name,
		Peer:            clientPeer(r, trustProxy),
		Path:            r.URL.Path,
		Headers:         lowerHeaders(r.Header),
	}

	resp := s.ProcessRequest(enrichedCtx, body, rc)
	if isNotification || resp == nil {
		writeEmpty(w, http.StatusAccepted, origin, nil)
		return
	}

	var extraHeaders map[string]string
	if rpcMethod == "initialize" {
		if resMap, ok := resp["result"].(map[string]any); ok {
			if neg, ok := resMap["protocolVersion"].(string); ok && IsSupportedProtocolVersion(neg) {
				var clientCaps map[string]any
				if pm, ok := reqMap["params"].(map[string]any); ok {
					clientCaps, _ = pm["capabilities"].(map[string]any)
				}
				createdSID, created := s.createSession(w, principal, neg, origin, clientCaps)
				if !created {
					return
				}
				extraHeaders = map[string]string{"Mcp-Session-Id": createdSID}
			}
		}
	}
	writeJSON(w, http.StatusOK, resp, origin, extraHeaders)
}

// LegacySSEHandler returns an http.Handler implementing the legacy MCP HTTP+SSE transport
// (GET /sse and POST /message?sessionId=...) with full Bearer authentication.
func (s *Server) LegacySSEHandler(cfg HTTPConfig) http.Handler {
	cfg = cfg.withDefaults()
	trustProxy := cfg.TrustProxy || s.TrustProxyHeaders
	localBind := cfg.Host == "127.0.0.1" || cfg.Host == "localhost" || cfg.Host == "::1"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHeader := r.Header.Get("Origin")
		allowedOrigin := resolveAllowedOrigin(r, cfg.AllowedOrigins, localBind, trustProxy)

		if hasBadSingletonHeaders(r) {
			writeEmpty(w, http.StatusBadRequest, allowedOrigin, nil)
			return
		}
		if originHeader != "" && allowedOrigin == "" {
			writeEmpty(w, http.StatusForbidden, "", nil)
			return
		}

		switch {
		case r.Method == http.MethodOptions && (r.URL.Path == "/sse" || r.URL.Path == "/message"):
			if originHeader == "" {
				writeMethodNotAllowed(w, "GET, POST, OPTIONS", allowedOrigin)
				return
			}
			writeEmpty(w, http.StatusNoContent, allowedOrigin, map[string]string{
				"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
				"Access-Control-Allow-Headers": "Content-Type, Accept, Authorization",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/sse":
			s.handleLegacySSEStream(w, r, allowedOrigin, trustProxy)
		case r.Method == http.MethodPost && r.URL.Path == "/message":
			s.handleLegacySSEPost(w, r, cfg.MaxRequestBytes, allowedOrigin, trustProxy)
		default:
			s.serveAuxiliaryRoute(w, r, cfg.MaxRequestBytes, allowedOrigin, trustProxy)
		}
	})
}

func (s *Server) handleLegacySSEStream(w http.ResponseWriter, r *http.Request, origin string, trustProxy bool) {
	if !mediaAccepts(r.Header.Get("Accept"), "text/event-stream") {
		writeEmpty(w, http.StatusNotAcceptable, origin, nil)
		return
	}
	principal, _, status := s.authenticateHTTP(r, trustProxy)
	if status == http.StatusUnauthorized {
		writeEmpty(w, http.StatusUnauthorized, origin, map[string]string{"WWW-Authenticate": s.wwwAuthenticateHeader()})
		return
	}
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeEmpty(w, http.StatusInternalServerError, origin, nil)
		return
	}

	sid := newRandomHex(16)
	sess := &legacySSESession{
		id:         sid,
		principal:  principal.Name,
		queue:      make(chan []byte, 128),
		disconnect: make(chan struct{}),
	}
	s.httpMu.Lock()
	s.sseSessions[sid] = sess
	s.httpMu.Unlock()

	defer func() {
		s.httpMu.Lock()
		delete(s.sseSessions, sid)
		s.httpMu.Unlock()
		s.subMu.Lock()
		delete(s.sessionSubscriptions, sid)
		s.subMu.Unlock()
	}()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	applyCORSHeaders(w, origin)
	w.WriteHeader(http.StatusOK)

	endpointMsg := fmt.Sprintf("event: endpoint\ndata: /message?sessionId=%s\n\n", sid)
	if _, err := w.Write([]byte(endpointMsg)); err != nil {
		return
	}
	flusher.Flush()

	keepalive := s.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	ticker := time.NewTicker(keepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sess.disconnect:
			return
		case payload := <-sess.queue:
			if _, err := w.Write(payload); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleLegacySSEPost(w http.ResponseWriter, r *http.Request, maxBytes int64, origin string, trustProxy bool) {
	body, status := readBoundedBody(w, r, maxBytes)
	if status != 0 {
		writeEmpty(w, status, origin, nil)
		return
	}
	if !contentTypeIsJSON(r.Header.Get("Content-Type")) {
		writeEmpty(w, http.StatusUnsupportedMediaType, origin, nil)
		return
	}
	principal, enrichedCtx, authStatus := s.authenticateHTTP(r, trustProxy)
	if authStatus == http.StatusUnauthorized {
		writeEmpty(w, http.StatusUnauthorized, origin, map[string]string{"WWW-Authenticate": s.wwwAuthenticateHeader()})
		return
	}
	if authStatus != 0 {
		writeEmpty(w, authStatus, origin, nil)
		return
	}

	sid := r.URL.Query().Get("sessionId")
	s.httpMu.Lock()
	sess, exists := s.sseSessions[sid]
	s.httpMu.Unlock()
	if !exists {
		writeEmpty(w, http.StatusNotFound, origin, nil)
		return
	}
	if sess.principal != principal.Name {
		writeEmpty(w, http.StatusForbidden, origin, nil)
		return
	}

	rc := RequestContext{
		Transport:       "sse",
		ProtocolVersion: sess.protocolVersion,
		SessionID:       sid,
		Principal:       principal.Name,
		Peer:            clientPeer(r, trustProxy),
		Path:            r.URL.Path,
		Headers:         lowerHeaders(r.Header),
	}
	resp := s.ProcessRequest(enrichedCtx, body, rc)
	if resp != nil {
		if resMap, ok := resp["result"].(map[string]any); ok {
			if neg, ok := resMap["protocolVersion"].(string); ok && IsSupportedProtocolVersion(neg) {
				s.httpMu.Lock()
				sess.protocolVersion = neg
				s.httpMu.Unlock()
			}
		}
		encoded, err := json.Marshal(resp)
		if err == nil {
			select {
			case sess.queue <- []byte(fmt.Sprintf("event: message\ndata: %s\n\n", string(encoded))):
			default:
			}
		}
	}
	writeEmpty(w, http.StatusAccepted, origin, nil)
}

// RunStreamableHTTP starts the Streamable HTTP server and blocks until ctx is cancelled or the listener errors.
func (s *Server) RunStreamableHTTP(ctx context.Context, cfg HTTPConfig) error {
	cfg = cfg.withDefaults()
	return s.serveHTTPListener(ctx, cfg, s.StreamableHTTPHandler(cfg), "Streamable HTTP", cfg.Endpoint)
}

// RunSSE starts the legacy HTTP+SSE server and blocks until ctx is cancelled or the listener errors.
func (s *Server) RunSSE(ctx context.Context, cfg HTTPConfig) error {
	cfg = cfg.withDefaults()
	return s.serveHTTPListener(ctx, cfg, s.LegacySSEHandler(cfg), "SSE", "/sse")
}

func (s *Server) serveHTTPListener(ctx context.Context, cfg HTTPConfig, handler http.Handler, modeLabel, displayPath string) error {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	actualAddr := ln.Addr().String()
	s.Logger.Info("MCP HTTP listener started", "mode", modeLabel, "url", fmt.Sprintf("http://%s%s", actualAddr, displayPath))

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       s.RequestTimeout,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		} else {
			errCh <- nil
		}
	}()

	select {
	case <-ctx.Done():
		s.closeAllSessions()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case serveErr := <-errCh:
		s.closeAllSessions()
		return serveErr
	}
}

func (s *Server) closeAllSessions() {
	s.httpMu.Lock()
	var sids []string
	for sid, sess := range s.httpSessions {
		sids = append(sids, sid)
		disconnectStreamLocked(sess)
	}
	s.httpSessions = make(map[string]*httpSession)
	for _, sseSess := range s.sseSessions {
		select {
		case <-sseSess.disconnect:
		default:
			close(sseSess.disconnect)
		}
	}
	s.sseSessions = make(map[string]*legacySSESession)
	s.httpMu.Unlock()
	for _, sid := range sids {
		s.cancelAllSessionElicitations(sid)
	}
}

// ==== HTTP Helpers ====

func readBoundedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, int) {
	if r.Body == nil {
		return nil, 0
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	defer limited.Close()
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge
		}
		return nil, http.StatusBadRequest
	}
	return body, 0
}

func hasBadSingletonHeaders(r *http.Request) bool {
	for _, name := range SingletonHTTPHeaders {
		vals := r.Header.Values(name)
		if len(vals) > 1 {
			return true
		}
		if len(vals) == 1 && strings.Contains(vals[0], ",") {
			return true
		}
	}
	return false
}

func resolveAllowedOrigin(r *http.Request, allowedOrigins []string, localBind, trustProxy bool) string {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	if slices.Contains(allowedOrigins, origin) {
		return origin
	}

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	authority := r.Host
	if trustProxy {
		if xfProto := firstCSV(r.Header.Get("X-Forwarded-Proto")); xfProto == "https" || xfProto == "http" {
			scheme = xfProto
		}
		if xfHost := firstCSV(r.Header.Get("X-Forwarded-Host")); xfHost != "" {
			authority = xfHost
		}
	}
	if authority != "" && origin == fmt.Sprintf("%s://%s", scheme, authority) {
		return origin
	}
	if len(allowedOrigins) > 0 || !localBind {
		return ""
	}
	hostLower := strings.ToLower(u.Hostname())
	if hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1" {
		return origin
	}
	return ""
}

func firstCSV(v string) string {
	if idx := strings.IndexByte(v, ','); idx >= 0 {
		return strings.TrimSpace(v[:idx])
	}
	return strings.TrimSpace(v)
}

func clientPeer(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := firstCSV(r.Header.Get("X-Forwarded-For")); xff != "" {
			return xff
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func lowerHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[strings.ToLower(k)] = strings.Join(vals, ", ")
		}
	}
	return out
}

func contentTypeIsJSON(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "application/json")
}

func mediaAccepts(accept string, targetTypes ...string) bool {
	if strings.TrimSpace(accept) == "" {
		return true
	}
	targets := make([]string, len(targetTypes))
	for i, t := range targetTypes {
		targets[i] = strings.ToLower(t)
	}
	for _, part := range strings.Split(accept, ",") {
		segments := strings.Split(part, ";")
		mt := strings.ToLower(strings.TrimSpace(segments[0]))
		q := 1.0
		for _, param := range segments[1:] {
			p := strings.ToLower(strings.TrimSpace(param))
			if strings.HasPrefix(p, "q=") {
				if parsed, err := strconv.ParseFloat(p[2:], 64); err == nil {
					q = parsed
				} else {
					q = 0
				}
			}
		}
		if q <= 0 {
			continue
		}
		if mt == "*/*" {
			return true
		}
		major, minor, hasSlash := strings.Cut(mt, "/")
		if hasSlash && minor == "*" {
			for _, target := range targets {
				if strings.HasPrefix(target, major+"/") {
					return true
				}
			}
		}
		if slices.Contains(targets, mt) {
			return true
		}
	}
	return false
}

func applyCORSHeaders(w http.ResponseWriter, origin string) {
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
		w.Header().Set("Vary", "Origin")
	}
}

func writeEmpty(w http.ResponseWriter, status int, origin string, extraHeaders map[string]string) {
	applyCORSHeaders(w, origin)
	for k, v := range extraHeaders {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
}

func writeMethodNotAllowed(w http.ResponseWriter, allow, origin string) {
	writeEmpty(w, http.StatusMethodNotAllowed, origin, map[string]string{"Allow": allow})
}

func writeJSON(w http.ResponseWriter, status int, payload any, origin string, extraHeaders map[string]string) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		writeEmpty(w, http.StatusInternalServerError, origin, nil)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
	applyCORSHeaders(w, origin)
	for k, v := range extraHeaders {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeCustomResponse(w http.ResponseWriter, resp *HTTPResponse, origin string) {
	if resp.ContentType != "" {
		w.Header().Set("Content-Type", resp.ContentType)
	}
	applyCORSHeaders(w, origin)
	for k, v := range resp.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(resp.Body)))
	w.WriteHeader(resp.Status)
	if len(resp.Body) > 0 {
		_, _ = w.Write(resp.Body)
	}
}
