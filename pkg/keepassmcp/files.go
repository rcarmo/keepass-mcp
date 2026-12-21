package keepassmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

const (
	mcpFilesExtension       = "io.modelcontextprotocol/files"
	fileUploadToolName      = "keepass_upload_attachment"
	fileDownloadToolName    = "keepass_download_attachment"
	fileTransferTokenHeader = "X-Keepass-File-Token"

	maxAttachmentBytes  int64 = 16 * 1024 * 1024 // 16 MiB per KDBX attachment
	maxLiveTransfers          = 64
	maxPendingPerCaller       = 4
	maxReservedBytes    int64 = 64 * 1024 * 1024 // 64 MiB total unconfirmed upload budget
	transferLifetime          = time.Hour
)

type clientFileCaps struct {
	upload   bool
	download bool
	declared bool
}

type parsedUploadFile struct {
	id         string
	name       string
	mimeType   string
	size       int64
	digestB64  string
	digestHex  string
	target     string
	overwrite  bool
	idempKey   string
}

type fileTransferRecord struct {
	tokenDigest  string
	principal    string
	tool         string
	canonicalArg string
	capsText     string
	target       string
	fileName     string
	mimeType     string
	overwrite    bool
	size         int64
	digestHex    string
	expiresAt    time.Time

	stagedBytes []byte
	stagedReady bool
	finalized   bool
	resultJSON  string
}

type fileTransferAdapter struct {
	mgr      *vault.Manager
	srv      *umcp.Server
	onMutate func(entryUUID string)
	gate     chan struct{}

	mu      sync.Mutex
	records map[string]*fileTransferRecord // keyed by sha256(token)
}

func registerFileTransferExtension(srv *umcp.Server, mgr *vault.Manager, onMutate func(entryUUID string)) {
	ft := &fileTransferAdapter{
		mgr:      mgr,
		srv:      srv,
		onMutate: onMutate,
		gate:     make(chan struct{}, 1),
		records:  make(map[string]*fileTransferRecord),
	}

	srv.EnableModern2026 = true

	// Register schemas for keepass_upload_attachment and keepass_download_attachment
	uploadSchema := buildUploadToolSchema()
	downloadSchema := buildDownloadToolSchema()

	fallback := func(_ context.Context, _ map[string]any) (any, error) {
		return nil, umcp.NewToolError("Experimental file transfer tools require MCP 2026-07-28 Streamable HTTP with io.modelcontextprotocol/files capabilities; use keepass_put_attachment / keepass_get_attachment on older revisions or stdio.")
	}

	srv.RegisterRawTool(
		fileUploadToolName,
		"Attach a binary or text file to a KeePass entry via the out-of-band io.modelcontextprotocol/files HTTP upload flow without placing file bytes in model context.",
		uploadSchema,
		fallback,
		umcp.WithToolTitle("Upload Entry Attachment (MCP Files)"),
		umcp.WithToolAnnotations(umcp.ToolAnnotations{
			ReadOnlyHint:    umcp.BoolPtr(false),
			DestructiveHint: umcp.BoolPtr(false),
			IdempotentHint:  umcp.BoolPtr(true),
			OpenWorldHint:   umcp.BoolPtr(false),
		}),
	)

	srv.RegisterRawTool(
		fileDownloadToolName,
		"Download a binary attachment from a KeePass entry via the out-of-band io.modelcontextprotocol/files HTTP download flow without placing file bytes in model context.",
		downloadSchema,
		fallback,
		umcp.WithToolTitle("Download Entry Attachment (MCP Files)"),
		umcp.WithToolAnnotations(umcp.ToolAnnotations{
			ReadOnlyHint:    umcp.BoolPtr(true),
			DestructiveHint: umcp.BoolPtr(false),
			IdempotentHint:  umcp.BoolPtr(true),
			OpenWorldHint:   umcp.BoolPtr(false),
		}),
	)

	// Gate visibility in tools/list to 2026-07-28 HTTP callers declaring io.modelcontextprotocol/files
	srv.ToolVisibilityFunc = func(ctx context.Context, toolName string, params map[string]any) bool {
		switch toolName {
		case fileUploadToolName:
			if !isModernHTTPContext(ctx) || mgr.Config().ReadOnly {
				return false
			}
			return parseClientFileCaps(params).upload
		case fileDownloadToolName:
			if !isModernHTTPContext(ctx) {
				return false
			}
			return parseClientFileCaps(params).download
		default:
			return true
		}
	}

	srv.ServerDiscoverFunc = func(ctx context.Context) map[string]any {
		extSettings := map[string]any{
			"maxInlineBytes": 0,
			"download":       map[string]any{},
		}
		if !mgr.Config().ReadOnly {
			extSettings["upload"] = map[string]any{}
		}
		return map[string]any{
			"resultType":        "complete",
			"ttlMs":             0,
			"cacheScope":        "private",
			"serverInfo":        map[string]any{"name": srv.Name, "version": srv.Version, "title": srv.Title},
			"instructions":      srv.InstructionsFunc(ctx),
			"supportedVersions": append([]string{umcp.StatelessProtocolVersion}, umcp.SupportedProtocolVersions...),
			"capabilities": map[string]any{
				"tools":     map[string]any{},
				"prompts":   map[string]any{},
				"resources": map[string]any{},
				"extensions": map[string]any{
					mcpFilesExtension: extSettings,
				},
			},
		}
	}

	srv.ToolsCallInterceptorFunc = func(ctx context.Context, params map[string]any) (map[string]any, *umcp.RPCError, bool) {
		name, _ := params["name"].(string)
		if name == fileUploadToolName || name == fileDownloadToolName {
			res, rpcErr := ft.handleToolCall(ctx, name, params)
			return res, rpcErr, true
		}
		if _, hasRS := params["requestState"]; hasRS && isModernHTTPContext(ctx) {
			return nil, &umcp.RPCError{Code: umcp.ErrCodeInvalidParams, Message: "Invalid file requestState"}, true
		}
		return nil, nil, false
	}

	srv.HTTPBodyRoute = &umcp.HTTPBodyRoute{
		Match: func(subPath string) bool {
			return subPath == "/files/upload" || subPath == "/files/download"
		},
		Handle: ft.handleHTTPTransfer,
	}
}

func isModernHTTPContext(ctx context.Context) bool {
	rc := umcp.GetRequestContext(ctx)
	return rc.Transport == "streamable-http" && rc.ProtocolVersion == umcp.StatelessProtocolVersion
}

func parseClientFileCaps(params map[string]any) clientFileCaps {
	if params == nil {
		return clientFileCaps{}
	}
	meta, _ := params["_meta"].(map[string]any)
	clientCaps, _ := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	exts, _ := clientCaps["extensions"].(map[string]any)
	settings, ok := exts[mcpFilesExtension].(map[string]any)
	if !ok {
		return clientFileCaps{}
	}
	if rev, exists := settings["revision"]; exists && rev != "" {
		return clientFileCaps{}
	}
	_, up := settings["upload"].(map[string]any)
	_, down := settings["download"].(map[string]any)
	return clientFileCaps{upload: up, download: down, declared: true}
}

func buildUploadToolSchema() map[string]any {
	digestSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"algorithm": map[string]any{"type": "string", "const": "sha-256"},
			"value":     map[string]any{"type": "string", "description": "Base64url-encoded SHA-256 digest (without padding)"},
		},
		"required":             []string{"algorithm", "value"},
		"additionalProperties": false,
	}
	fileSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":       map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
			"name":     map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "description": "Attachment filename (e.g. 'id_ed25519', 'client.p12')"},
			"mimeType": map[string]any{"type": "string"},
			"size":     map[string]any{"type": "integer", "minimum": 1, "maximum": maxAttachmentBytes},
			"digest":   digestSchema,
		},
		"required":             []string{"id", "name", "mimeType", "size", "digest"},
		"additionalProperties": false,
		"x-mcp-file": map[string]any{
			"accept":  []string{"*/*"},
			"maxSize": maxAttachmentBytes,
		},
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target":          map[string]any{"type": "string", "description": "Target entry UUID or canonical slash path"},
			"overwrite":       map[string]any{"type": "boolean", "description": "Replace existing attachment with the same filename"},
			"idempotency_key": map[string]any{"type": "string", "description": "Unique logical call identifier"},
			"file":            fileSchema,
		},
		"required":             []string{"target", "idempotency_key", "file"},
		"additionalProperties": false,
	}
}

func buildDownloadToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{"type": "string", "description": "Target entry UUID or canonical slash path"},
			"name":   map[string]any{"type": "string", "description": "Attachment filename to download"},
		},
		"required":             []string{"target", "name"},
		"additionalProperties": false,
	}
}

func (ft *fileTransferAdapter) handleToolCall(ctx context.Context, toolName string, params map[string]any) (map[string]any, *umcp.RPCError) {
	if !isModernHTTPContext(ctx) {
		return nil, &umcp.RPCError{
			Code:    umcp.ErrCodeMethodNotFound,
			Message: "Experimental file tools require MCP 2026-07-28 Streamable HTTP",
		}
	}
	if toolName == fileUploadToolName && ft.mgr.Config().ReadOnly {
		return nil, &umcp.RPCError{
			Code:    umcp.ErrCodeMethodNotFound,
			Message: "Tool not found: " + toolName,
		}
	}

	rc := umcp.GetRequestContext(ctx)
	principal := rc.Principal
	if principal == "" {
		return fileToolErrorResult("File transfer is not authorized"), nil
	}

	args, ok := params["arguments"].(map[string]any)
	if !ok {
		if _, hasRS := params["requestState"]; hasRS {
			return nil, invalidRequestStateErr()
		}
		return fileToolErrorResult("File tool arguments must be an object"), nil
	}

	caps := parseClientFileCaps(params)
	capsText := fmt.Sprintf("%t/%t", caps.upload, caps.download)
	endpointPath := rc.Path
	if endpointPath == "" {
		endpointPath = "/mcp"
	}
	endpointBase := strings.TrimRight(endpointPath, "/")

	if toolName == fileDownloadToolName {
		if _, hasRS := params["requestState"]; hasRS {
			return nil, invalidRequestStateErr()
		}
		if !caps.download {
			return nil, missingCapabilityErr("download")
		}
		return ft.initiateDownload(ctx, principal, endpointBase, args, capsText)
	}

	// Upload flow (Phase 1 initiation or Phase 3 requestState confirmation)
	parsed, canonicalArgs, err := parseUploadArgs(args)
	if err != nil {
		if _, hasRS := params["requestState"]; hasRS {
			return nil, invalidRequestStateErr()
		}
		return fileToolErrorResult(err.Error()), nil
	}

	if rawState, hasRS := params["requestState"]; hasRS {
		stateToken, ok := rawState.(string)
		if !ok || stateToken == "" {
			return nil, invalidRequestStateErr()
		}
		return ft.confirmUpload(ctx, principal, toolName, canonicalArgs, capsText, stateToken, parsed)
	}

	if !caps.upload {
		return nil, missingCapabilityErr("upload")
	}

	// Verify target entry exists (and check overwrite policy) before issuing upload target
	detail, err := ft.mgr.GetEntry(ctx, parsed.target, false, false)
	if err != nil {
		return fileToolErrorResult(err.Error()), nil
	}
	if !parsed.overwrite {
		for _, att := range detail.Attachments {
			if strings.EqualFold(att.Name, parsed.name) {
				return fileToolErrorResult(fmt.Sprintf("attachment %q already exists on %q (pass overwrite=true to replace)", parsed.name, detail.Path)), nil
			}
		}
	}

	token, rec, err := ft.issueRecord(&fileTransferRecord{
		principal:    principal,
		tool:         toolName,
		canonicalArg: canonicalArgs,
		capsText:     capsText,
		target:       detail.UUID,
		fileName:     parsed.name,
		mimeType:     parsed.mimeType,
		overwrite:    parsed.overwrite,
		size:         parsed.size,
		digestHex:    parsed.digestHex,
	})
	if err != nil {
		return fileToolErrorResult(err.Error()), nil
	}

	return map[string]any{
		"resultType":   "upload_required",
		"requestState": token,
		"uploads": []any{
			map[string]any{
				"fileId":      parsed.id,
				"path":        endpointBase + "/files/upload",
				"method":      "POST",
				"credentials": "include",
				"expiresAt":   rec.expiresAt.UTC().Format(time.RFC3339),
				"headers": map[string]string{
					"Content-Type":          parsed.mimeType,
					fileTransferTokenHeader: token,
				},
			},
		},
	}, nil
}

func (ft *fileTransferAdapter) confirmUpload(
	ctx context.Context,
	principal, toolName, canonicalArgs, capsText, token string,
	parsed parsedUploadFile,
) (map[string]any, *umcp.RPCError) {
	ft.mu.Lock()
	ft.pruneExpiredLocked(time.Now())
	rec := ft.records[hashTokenHex(token)]
	if rec == nil || rec.principal != principal || rec.tool != toolName || rec.canonicalArg != canonicalArgs || rec.capsText != capsText {
		ft.mu.Unlock()
		return nil, invalidRequestStateErr()
	}
	if rec.finalized && rec.resultJSON != "" {
		cachedJSON := rec.resultJSON
		ft.mu.Unlock()
		var cached map[string]any
		_ = json.Unmarshal([]byte(cachedJSON), &cached)
		return cached, nil
	}
	if !rec.stagedReady || int64(len(rec.stagedBytes)) != parsed.size {
		ft.mu.Unlock()
		return fileToolErrorResult("Uploaded bytes have not been staged or verified yet"), nil
	}
	stagedCopy := append([]byte(nil), rec.stagedBytes...)
	targetUUID := rec.target
	attName := rec.fileName
	overwrite := rec.overwrite
	ft.mu.Unlock()

	meta, err := ft.mgr.PutAttachment(ctx, vault.PutAttachmentInput{
		Target:    targetUUID,
		Name:      attName,
		Base64:    base64.StdEncoding.EncodeToString(stagedCopy),
		Overwrite: overwrite,
	})
	if err != nil {
		return fileToolErrorResult(err.Error()), nil
	}
	if ft.onMutate != nil {
		ft.onMutate(targetUUID)
	}

	payload := map[string]any{
		"status":     "attached",
		"target":     targetUUID,
		"attachment": meta,
	}
	result := fileToolCompleteResult(payload)
	encodedRes, _ := json.Marshal(result)

	ft.mu.Lock()
	if cur := ft.records[hashTokenHex(token)]; cur != nil {
		cur.finalized = true
		cur.stagedBytes = nil // Release staged buffer immediately after KDBX commit
		cur.resultJSON = string(encodedRes)
	}
	ft.mu.Unlock()

	return result, nil
}

func (ft *fileTransferAdapter) initiateDownload(
	ctx context.Context,
	principal, endpointBase string,
	args map[string]any,
	capsText string,
) (map[string]any, *umcp.RPCError) {
	if !hasOnlyKeys(args, "target", "name") {
		return fileToolErrorResult("Unrecognized download arguments (expected target and name)"), nil
	}
	target, ok1 := args["target"].(string)
	name, ok2 := args["name"].(string)
	if !ok1 || !ok2 || strings.TrimSpace(target) == "" || strings.TrimSpace(name) == "" {
		return fileToolErrorResult("Both 'target' and 'name' must be non-empty strings"), nil
	}

	att, err := ft.mgr.GetAttachment(ctx, target, name, false)
	if err != nil {
		return fileToolErrorResult(err.Error()), nil
	}
	if att.SizeBytes <= 0 {
		return fileToolErrorResult("Attachment is empty"), nil
	}
	digestRaw, err := hex.DecodeString(att.SHA256)
	if err != nil || len(digestRaw) != sha256.Size {
		return fileToolErrorResult("Attachment digest unavailable"), nil
	}
	mimeType := att.MimeHint
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	canonicalBytes, _ := json.Marshal(map[string]string{"uuid": att.UUID, "name": att.Name})
	token, rec, err := ft.issueRecord(&fileTransferRecord{
		principal:    principal,
		tool:         fileDownloadToolName,
		canonicalArg: string(canonicalBytes),
		capsText:     capsText,
		target:       att.UUID,
		fileName:     att.Name,
		mimeType:     mimeType,
		size:         int64(att.SizeBytes),
		digestHex:    att.SHA256,
	})
	if err != nil {
		return fileToolErrorResult(err.Error()), nil
	}

	summary := map[string]any{
		"uuid":       att.UUID,
		"path":       att.Path,
		"name":       att.Name,
		"size_bytes": att.SizeBytes,
		"sha256":     att.SHA256,
		"mime_type":  mimeType,
	}
	result := fileToolCompleteResult(summary)
	result["_meta"] = map[string]any{
		mcpFilesExtension: map[string]any{
			"downloads": []any{
				map[string]any{
					"name":        att.Name,
					"mimeType":    mimeType,
					"size":        att.SizeBytes,
					"digest":      map[string]any{"algorithm": "sha-256", "value": base64.RawURLEncoding.EncodeToString(digestRaw)},
					"path":        endpointBase + "/files/download",
					"credentials": "include",
					"expiresAt":   rec.expiresAt.UTC().Format(time.RFC3339),
					"headers": map[string]string{
						fileTransferTokenHeader: token,
					},
				},
			},
		},
	}
	return result, nil
}

func (ft *fileTransferAdapter) handleHTTPTransfer(ctx context.Context, w http.ResponseWriter, r *http.Request, subPath string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	isUpload := subPath == "/files/upload"
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, "+fileTransferTokenHeader)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if (isUpload && r.Method != http.MethodPost) || (!isUpload && r.Method != http.MethodGet) {
		writeTransferErr(w, http.StatusMethodNotAllowed)
		return
	}

	// Authenticate Bearer token against KDBX vault
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeTransferErr(w, http.StatusUnauthorized)
		return
	}
	bearerTok := strings.TrimSpace(authHeader[7:])
	principalID, err := ft.mgr.Authenticate(ctx, bearerTok)
	if err != nil || principalID == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeTransferErr(w, http.StatusUnauthorized)
		return
	}
	if isUpload && ft.mgr.Config().ReadOnly {
		writeTransferErr(w, http.StatusForbidden)
		return
	}

	xferToken := strings.TrimSpace(r.Header.Get(fileTransferTokenHeader))
	if !isValidBase64URLToken(xferToken) {
		writeTransferErr(w, http.StatusNotFound)
		return
	}

	now := time.Now()
	ft.mu.Lock()
	ft.pruneExpiredLocked(now)
	rec := ft.records[hashTokenHex(xferToken)]
	if rec == nil || rec.principal != principalID {
		ft.mu.Unlock()
		writeTransferErr(w, http.StatusNotFound)
		return
	}
	if (isUpload && rec.tool != fileUploadToolName) || (!isUpload && rec.tool != fileDownloadToolName) {
		ft.mu.Unlock()
		writeTransferErr(w, http.StatusNotFound)
		return
	}
	expectedSize := rec.size
	expectedMime := rec.mimeType
	expectedDigest := rec.digestHex
	targetUUID := rec.target
	fileName := rec.fileName
	alreadyFinalized := rec.finalized
	ft.mu.Unlock()

	select {
	case ft.gate <- struct{}{}:
		defer func() { <-ft.gate }()
	default:
		writeTransferErr(w, http.StatusTooManyRequests)
		return
	}

	if isUpload {
		mediaType, _, mErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		expectedMediaType, _, _ := mime.ParseMediaType(expectedMime)
		if mErr != nil || !strings.EqualFold(mediaType, expectedMediaType) {
			writeTransferErr(w, http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength != expectedSize {
			writeTransferErr(w, http.StatusBadRequest)
			return
		}
		raw, err := umcp.ReadExactBounded(r.Body, expectedSize)
		if err != nil {
			writeTransferErr(w, http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != expectedDigest {
			writeTransferErr(w, http.StatusBadRequest)
			return
		}
		if alreadyFinalized {
			writeTransferJSON(w, http.StatusOK, map[string]any{"uploaded": true})
			return
		}

		ft.mu.Lock()
		cur := ft.records[hashTokenHex(xferToken)]
		if cur == nil || time.Now().After(cur.expiresAt) {
			ft.mu.Unlock()
			writeTransferErr(w, http.StatusNotFound)
			return
		}
		cur.stagedBytes = raw
		cur.stagedReady = true
		ft.mu.Unlock()

		writeTransferJSON(w, http.StatusOK, map[string]any{"uploaded": true})
		return
	}

	// Download: read attachment from KDBX, verify exact size and SHA-256 before sending headers!
	vCtx := vault.WithToken(ctx, bearerTok)
	att, err := ft.mgr.GetAttachment(vCtx, targetUUID, fileName, false)
	if err != nil {
		writeTransferErr(w, http.StatusNotFound)
		return
	}
	rawBytes, err := base64.StdEncoding.DecodeString(att.Base64)
	if err != nil || int64(len(rawBytes)) != expectedSize || att.SHA256 != expectedDigest {
		writeTransferErr(w, http.StatusNotFound)
		return
	}

	safeFilename := sanitizeAttachmentName(fileName)
	w.Header().Set("Content-Type", expectedMime)
	w.Header().Set("Content-Length", strconv.FormatInt(expectedSize, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": safeFilename}))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, strings.NewReader(string(rawBytes)))
}

func (ft *fileTransferAdapter) issueRecord(rec *fileTransferRecord) (string, *fileTransferRecord, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	now := time.Now()
	rec.tokenDigest = hashTokenHex(token)
	rec.expiresAt = now.Add(transferLifetime)

	ft.mu.Lock()
	defer ft.mu.Unlock()
	ft.pruneExpiredLocked(now)

	if len(ft.records) >= maxLiveTransfers {
		return "", nil, errors.New("file transfer table quota reached")
	}
	if rec.tool == fileUploadToolName {
		pendingForPrincipal := 0
		var reserved int64
		for _, r := range ft.records {
			if !r.finalized && r.tool == fileUploadToolName {
				reserved += r.size
				if r.principal == rec.principal {
					pendingForPrincipal++
				}
			}
		}
		if pendingForPrincipal >= maxPendingPerCaller || reserved+rec.size > maxReservedBytes {
			return "", nil, errors.New("unconfirmed upload quota exceeded")
		}
	}

	ft.records[rec.tokenDigest] = rec
	return token, rec, nil
}

func (ft *fileTransferAdapter) pruneExpiredLocked(now time.Time) {
	for k, r := range ft.records {
		if now.After(r.expiresAt) {
			delete(ft.records, k)
		}
	}
}

func parseUploadArgs(args map[string]any) (parsedUploadFile, string, error) {
	var out parsedUploadFile
	if !hasOnlyKeys(args, "target", "overwrite", "idempotency_key", "file") {
		return out, "", errors.New("unrecognized upload parameter(s)")
	}
	target, okT := args["target"].(string)
	idemp, okI := args["idempotency_key"].(string)
	if !okT || !okI || strings.TrimSpace(target) == "" || strings.TrimSpace(idemp) == "" || len(idemp) > 256 {
		return out, "", errors.New("target and idempotency_key must be non-empty strings")
	}
	out.target = strings.TrimSpace(target)
	out.idempKey = idemp

	if rawOW, exists := args["overwrite"]; exists && rawOW != nil {
		b, ok := rawOW.(bool)
		if !ok {
			return out, "", errors.New("overwrite must be a boolean")
		}
		out.overwrite = b
	}

	fileObj, ok := args["file"].(map[string]any)
	if !ok || !hasOnlyKeys(fileObj, "id", "name", "mimeType", "size", "digest") {
		return out, "", errors.New("file must contain only id, name, mimeType, size, and digest (inline data is disabled)")
	}
	id, okID := fileObj["id"].(string)
	if !okID || utf8.RuneCountInString(id) < 1 || utf8.RuneCountInString(id) > 128 {
		return out, "", errors.New("file.id must be 1..128 characters")
	}
	rawName, okN := fileObj["name"].(string)
	cleanName := sanitizeAttachmentName(rawName)
	if !okN || cleanName == "" || len(cleanName) > 256 {
		return out, "", errors.New("file.name is required")
	}
	mimeStr, okM := fileObj["mimeType"].(string)
	if !okM || strings.TrimSpace(mimeStr) == "" {
		return out, "", errors.New("file.mimeType is required")
	}
	if _, _, err := mime.ParseMediaType(mimeStr); err != nil {
		return out, "", errors.New("file.mimeType is invalid")
	}

	size, err := parseStrictInt64(fileObj["size"])
	if err != nil || size <= 0 || size > maxAttachmentBytes {
		return out, "", fmt.Errorf("file.size must be a positive integer <= %d", maxAttachmentBytes)
	}

	digestObj, okD := fileObj["digest"].(map[string]any)
	if !okD || !hasOnlyKeys(digestObj, "algorithm", "value") || digestObj["algorithm"] != "sha-256" {
		return out, "", errors.New("file.digest must specify algorithm='sha-256' and base64url value")
	}
	dVal, _ := digestObj["value"].(string)
	dBytes, okB64 := decodeBase64URLSHA256(dVal)
	if !okB64 {
		return out, "", errors.New("file.digest.value must be an unpadded base64url SHA-256 digest")
	}

	out.id = id
	out.name = cleanName
	out.mimeType = strings.TrimSpace(mimeStr)
	out.size = size
	out.digestB64 = dVal
	out.digestHex = hex.EncodeToString(dBytes[:])

	canonicalBytes, _ := json.Marshal(struct {
		Target    string `json:"target"`
		Overwrite bool   `json:"overwrite"`
		IdempKey  string `json:"idempotency_key"`
		ID        string `json:"id"`
		Name      string `json:"name"`
		MimeType  string `json:"mimeType"`
		Size      int64  `json:"size"`
		Digest    string `json:"digest"`
	}{
		Target:    out.target,
		Overwrite: out.overwrite,
		IdempKey:  out.idempKey,
		ID:        out.id,
		Name:      out.name,
		MimeType:  out.mimeType,
		Size:      out.size,
		Digest:    out.digestB64,
	})
	return out, string(canonicalBytes), nil
}

func sanitizeAttachmentName(raw string) string {
	cleaned := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	base := filepath.Base(cleaned)
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}

func parseStrictInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, nil
		}
		f, err := n.Float64()
		if err != nil || float64(int64(f)) != f {
			return 0, errors.New("not an integer")
		}
		return int64(f), nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case float64:
		if float64(int64(n)) != n {
			return 0, errors.New("not an integer")
		}
		return int64(n), nil
	default:
		return 0, errors.New("not a number")
	}
}

func decodeBase64URLSHA256(val string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	if len(val) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return out, false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(out[:], []byte(val))
	return out, err == nil && n == sha256.Size
}

func isValidBase64URLToken(tok string) bool {
	_, ok := decodeBase64URLSHA256(tok)
	return ok
}

func hashTokenHex(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func hasOnlyKeys(m map[string]any, allowed ...string) bool {
	for k := range m {
		matched := false
		for _, a := range allowed {
			if k == a {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func missingCapabilityErr(capName string) *umcp.RPCError {
	return &umcp.RPCError{
		Code:    umcp.ErrCodeMissingCapability,
		Message: "Required client file capability missing",
		Data: map[string]any{
			"requiredCapabilities": map[string]any{
				"extensions": map[string]any{
					mcpFilesExtension: map[string]any{
						capName: map[string]any{},
					},
				},
			},
		},
	}
}

func invalidRequestStateErr() *umcp.RPCError {
	return &umcp.RPCError{
		Code:    umcp.ErrCodeInvalidParams,
		Message: "Invalid file requestState or binding",
	}
}

func fileToolErrorResult(msg string) map[string]any {
	return map[string]any{
		"resultType": "complete",
		"isError":    true,
		"content":    []map[string]any{umcp.TextContent(msg)},
	}
}

func fileToolCompleteResult(structured map[string]any) map[string]any {
	encoded, _ := json.MarshalIndent(structured, "", "  ")
	return map[string]any{
		"resultType":        "complete",
		"content":           []map[string]any{umcp.TextContent(string(encoded))},
		"structuredContent": structured,
	}
}

func writeTransferJSON(w http.ResponseWriter, status int, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeTransferErr(w http.ResponseWriter, status int) {
	writeTransferJSON(w, status, map[string]string{"error": "file transfer unavailable"})
}
