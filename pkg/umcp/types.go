package umcp

import (
	"context"
	"fmt"
	"slices"
)

// SupportedProtocolVersions lists MCP protocol revisions newest-first, matching rcarmo/umcp.
var SupportedProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// HTTPDefaultProtocolVersion is assumed on stateless Streamable HTTP requests without MCP-Protocol-Version.
const HTTPDefaultProtocolVersion = "2025-03-26"

// UMCPVersion is the core library version advertised when Server.Version is unset.
const UMCPVersion = "0.4.0-go"

// Standard JSON-RPC 2.0 & MCP error codes.
const (
	ErrCodeParseError       = -32700
	ErrCodeInvalidRequest   = -32600
	ErrCodeMethodNotFound   = -32601
	ErrCodeInvalidParams    = -32602
	ErrCodeInternalError    = -32603
	ErrCodeResourceNotFound = -32002
	ErrCodeRequestCancelled = -32800
)

// SingletonHTTPHeaders are HTTP headers that must not appear multiple times with conflicting values.
var SingletonHTTPHeaders = []string{
	"host",
	"authorization",
	"origin",
	"mcp-protocol-version",
	"mcp-session-id",
	"content-length",
}

// Principal represents an authenticated caller. Name must never contain raw secret material.
type Principal struct {
	Name     string
	Roles    []string
	Metadata map[string]string
}

// Clone returns a defensive copy of Principal.
func (p *Principal) Clone() *Principal {
	if p == nil {
		return nil
	}
	roles := slices.Clone(p.Roles)
	meta := make(map[string]string, len(p.Metadata))
	for k, v := range p.Metadata {
		meta[k] = v
	}
	return &Principal{
		Name:     p.Name,
		Roles:    roles,
		Metadata: meta,
	}
}

// HasRole reports whether Principal holds the named role.
func (p *Principal) HasRole(role string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Roles, role)
}

// RequestContext holds immutable per-request metadata exposed via Context.
type RequestContext struct {
	Transport       string
	RequestID       any
	ProgressToken   any
	ProtocolVersion string
	SessionID       string
	Principal       string
	Peer            string
	Path            string
	Headers         map[string]string
	ProgressFunc    func(progress float64, total *float64, message string)
}

type requestContextKey struct{}

// WithRequestContext attaches a RequestContext to ctx with defensively copied headers.
func WithRequestContext(ctx context.Context, rc RequestContext) context.Context {
	headers := make(map[string]string, len(rc.Headers))
	for k, v := range rc.Headers {
		headers[k] = v
	}
	rc.Headers = headers
	return context.WithValue(ctx, requestContextKey{}, rc)
}

// GetRequestContext returns the RequestContext attached to ctx, or a zero value.
func GetRequestContext(ctx context.Context) RequestContext {
	if ctx == nil {
		return RequestContext{}
	}
	if rc, ok := ctx.Value(requestContextKey{}).(RequestContext); ok {
		return rc
	}
	return RequestContext{}
}

// NotifyProgress sends an MCP progress notification if the active request supplied _meta.progressToken.
func NotifyProgress(ctx context.Context, progress float64, total *float64, message string) {
	rc := GetRequestContext(ctx)
	if rc.ProgressToken == nil || rc.ProgressFunc == nil {
		return
	}
	rc.ProgressFunc(progress, total, message)
}

// HTTPResponse represents a response returned from an auxiliary HTTP route handler.
type HTTPResponse struct {
	Status      int
	Body        []byte
	ContentType string
	Headers     map[string]string
}

// Icon represents an MCP 2025-11-25 display icon.
type Icon struct {
	Src      string   `json:"src"`
	MimeType string   `json:"mimeType,omitempty"`
	Sizes    []string `json:"sizes,omitempty"`
}

// ToolAnnotations holds MCP behavioral hints for planners.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// BoolPtr returns a pointer to v.
func BoolPtr(v bool) *bool { return &v }

// ToolResult allows a tool handler to return explicit content items, structuredContent, or isError.
type ToolResult struct {
	Content           []map[string]any
	StructuredContent any
	HasStructured     bool
	IsError           bool
	Meta              map[string]any
}

// ToWire builds the protocol-version-appropriate tools/call result map.
func (tr ToolResult) ToWire(protocolVersion string) (map[string]any, error) {
	content := make([]map[string]any, 0, len(tr.Content))
	for i, item := range tr.Content {
		typ, ok := item["type"].(string)
		if !ok || typ == "" {
			return nil, fmt.Errorf("content[%d] must have a non-empty string 'type'", i)
		}
		if typ == "resource_link" && !ProtocolVersionAtLeast(protocolVersion, "2025-06-18") {
			content = append(content, resourceLinkAsText(item))
		} else {
			copied := make(map[string]any, len(item))
			for k, v := range item {
				copied[k] = v
			}
			content = append(content, copied)
		}
	}
	res := map[string]any{
		"content": content,
	}
	if tr.HasStructured {
		res["structuredContent"] = tr.StructuredContent
	}
	if tr.IsError {
		res["isError"] = true
	}
	if len(tr.Meta) > 0 {
		meta := make(map[string]any, len(tr.Meta))
		for k, v := range tr.Meta {
			meta[k] = v
		}
		res["_meta"] = meta
	}
	return res, nil
}

// TextContent constructs an MCP text content item.
func TextContent(text string) map[string]any {
	return map[string]any{
		"type": "text",
		"text": text,
	}
}

// ResourceLink constructs an MCP resource_link content item (auto-downgraded before 2025-06-18).
func ResourceLink(uri, name, title, description, mimeType string, size *int64) map[string]any {
	item := map[string]any{
		"type": "resource_link",
		"uri":  uri,
		"name": name,
	}
	if title != "" {
		item["title"] = title
	}
	if description != "" {
		item["description"] = description
	}
	if mimeType != "" {
		item["mimeType"] = mimeType
	}
	if size != nil {
		item["size"] = *size
	}
	return item
}

func resourceLinkAsText(item map[string]any) map[string]any {
	label, _ := item["title"].(string)
	if label == "" {
		label, _ = item["name"].(string)
	}
	if label == "" {
		label = "resource"
	}
	uri, _ := item["uri"].(string)
	return TextContent(fmt.Sprintf("%s: %s", label, uri))
}

// PromptMessage represents a message in a prompts/get response.
type PromptMessage struct {
	Role    string         `json:"role"`
	Content map[string]any `json:"content"`
}

// PromptResult represents a structured prompts/get return payload.
type PromptResult struct {
	Description string          `json:"description,omitempty"`
	Categories  []string        `json:"categories,omitempty"`
	Messages    []PromptMessage `json:"messages"`
	Metadata    map[string]any  `json:"metadata,omitempty"`
}

// ResourceContent represents a single content item returned by resources/read.
type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"` // base64-encoded binary
	IsBinary bool   `json:"-"`
}

// CompletionResult represents values returned by a completion provider.
type CompletionResult struct {
	Values  []string
	Total   *int
	HasMore *bool
}

// IsSupportedProtocolVersion reports whether v is a supported MCP revision.
func IsSupportedProtocolVersion(v string) bool {
	return slices.Contains(SupportedProtocolVersions, v)
}

// ExactOrFallback returns accepted if supported, otherwise preferred.
func ExactOrFallback(accepted, preferred string) string {
	if IsSupportedProtocolVersion(accepted) {
		return accepted
	}
	return preferred
}

// ProtocolVersionAtLeast reports whether version is supported and >= minimum.
func ProtocolVersionAtLeast(version, minimum string) bool {
	if !IsSupportedProtocolVersion(version) {
		return false
	}
	return version >= minimum
}

// ProtocolVersionError builds an actionable error body matching umcp_shared.py.
func ProtocolVersionError(version *string) map[string]any {
	msg := "missing MCP-Protocol-Version header"
	if version != nil {
		msg = "unsupported MCP-Protocol-Version header"
	}
	out := map[string]any{
		"error":     msg,
		"expected":  SupportedProtocolVersions[0],
		"supported": SupportedProtocolVersions,
	}
	if version != nil {
		out["received"] = *version
	}
	return out
}
