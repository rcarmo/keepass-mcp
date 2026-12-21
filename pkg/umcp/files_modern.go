package umcp

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// StatelessProtocolVersion is the MCP stateless HTTP protocol revision supporting server/discover and extensions.
const StatelessProtocolVersion = "2026-07-28"

// ProtocolVersionMetaKey is the _meta key required on 2026-07-28 requests.
const ProtocolVersionMetaKey = "io.modelcontextprotocol/protocolVersion"

// Standard 2026-07-28 & extension JSON-RPC error codes.
const (
	ErrCodeMetadataMismatch   = -32020
	ErrCodeMissingCapability  = -32021
	ErrCodeUnsupportedVersion = -32022
)

// RPCError represents an explicit JSON-RPC error object returned by interceptors.
type RPCError struct {
	Code    int
	Message string
	Data    any
}

// HTTPBodyRoute handles streaming binary child endpoints under the MCP HTTP endpoint
// (such as <endpoint>/files/upload and <endpoint>/files/download).
type HTTPBodyRoute struct {
	Match  func(subPath string) bool
	Handle func(ctx context.Context, w http.ResponseWriter, r *http.Request, subPath string)
}

func (s *Server) isModern2026Request(r *http.Request, params map[string]any) bool {
	if !s.EnableModern2026 {
		return false
	}
	hdr := r.Header.Get("Mcp-Protocol-Version")
	meta, _ := params["_meta"].(map[string]any)
	metaVer, _ := meta[ProtocolVersionMetaKey].(string)
	return hdr == StatelessProtocolVersion || metaVer == StatelessProtocolVersion
}

func (s *Server) validateModern2026Request(r *http.Request, reqMap, params map[string]any) *RPCError {
	hdr := r.Header.Get("Mcp-Protocol-Version")
	meta, _ := params["_meta"].(map[string]any)
	metaVer, _ := meta[ProtocolVersionMetaKey].(string)
	mismatch := func(key string) *RPCError {
		return &RPCError{
			Code:    ErrCodeMetadataMismatch,
			Message: "Missing or mismatched " + key + " request metadata",
		}
	}

	if hdr == "" || hdr != metaVer {
		return mismatch("Mcp-Protocol-Version")
	}
	for _, k := range []string{"Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		if len(r.Header.Values(k)) > 1 {
			return mismatch(k)
		}
	}
	if hdr != StatelessProtocolVersion && !IsSupportedProtocolVersion(hdr) {
		return &RPCError{
			Code:    ErrCodeUnsupportedVersion,
			Message: "Unsupported protocol version",
			Data: map[string]any{
				"requested": hdr,
				"supported": append([]string{StatelessProtocolVersion}, SupportedProtocolVersions...),
			},
		}
	}

	method, _ := reqMap["method"].(string)
	if method == "" || r.Header.Get("Mcp-Method") != method {
		return mismatch("Mcp-Method")
	}

	var nameParamKey string
	switch method {
	case "tools/call", "prompts/get":
		nameParamKey = "name"
	case "resources/read":
		nameParamKey = "uri"
	}

	if nameParamKey != "" {
		expectedName, _ := params[nameParamKey].(string)
		decodedHeader, ok := decodeMCPNameHeader(r.Header.Get("Mcp-Name"))
		if !ok || expectedName == "" || decodedHeader != expectedName {
			return mismatch("Mcp-Name")
		}
	} else if len(r.Header.Values("Mcp-Name")) != 0 {
		return mismatch("Mcp-Name")
	}

	return nil
}

func decodeMCPNameHeader(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if encoded, ok := strings.CutPrefix(value, "=?base64?"); ok {
		if encoded, ok := strings.CutSuffix(encoded, "?="); ok {
			raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
			return string(raw), err == nil && utf8.Valid(raw)
		}
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return "", false
		}
	}
	return value, true
}

// ReadExactBounded reads exactly size bytes from r without buffering more than size.
func ReadExactBounded(r io.Reader, size int64) ([]byte, error) {
	buf := make([]byte, size)
	_, err := io.ReadFull(io.LimitReader(r, size), buf)
	if err != nil {
		return nil, err
	}
	return buf, nil
}
