package umcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// ToolError is an actionable domain/user error returned by a tool handler whose message
// is safe (contains no secrets or host internals) to display to an authenticated MCP caller
// across all transports, including Streamable HTTP.
type ToolError struct {
	Message string
}

func (e *ToolError) Error() string { return e.Message }

// NewToolError constructs a safe, actionable tool-level error message.
func NewToolError(format string, args ...any) error {
	return &ToolError{Message: fmt.Sprintf(format, args...)}
}

// CompletionProvider supplies dynamic completion candidates for prompt or resource template arguments.
type CompletionProvider func(ctx context.Context, prefix string, arguments map[string]string) (CompletionResult, error)

type registeredTool struct {
	name         string
	title        string
	description  string
	icons        []Icon
	inputSchema  map[string]any
	outputSchema map[string]any
	annotations  ToolAnnotations
	hidden       bool
	invoke       func(ctx context.Context, rawArgs map[string]any) (any, error)
}

type registeredPrompt struct {
	name        string
	title       string
	description string
	categories  []string
	icons       []Icon
	arguments   []map[string]any
	inputSchema map[string]any
	invoke      func(ctx context.Context, rawArgs map[string]any) (any, error)
}

type registeredResource struct {
	uri         string
	name        string
	title       string
	description string
	mimeType    string
	annotations map[string]any
	read        func(ctx context.Context, uri string) ([]ResourceContent, error)
}

type registeredResourceTemplate struct {
	uriTemplate string
	name        string
	title       string
	description string
	mimeType    string
	annotations map[string]any
	pattern     *regexp.Regexp
	paramNames  []string
	inputSchema map[string]any
	read        func(ctx context.Context, uri string, params map[string]string) ([]ResourceContent, error)
}

// ToolOption customizes tool registration metadata.
type ToolOption func(*registeredTool)

// WithToolTitle sets the optional human-friendly MCP tool title.
func WithToolTitle(title string) ToolOption {
	return func(rt *registeredTool) { rt.title = title }
}

// WithToolAnnotations overrides automatic naming-based tool annotations.
func WithToolAnnotations(ann ToolAnnotations) ToolOption {
	return func(rt *registeredTool) { rt.annotations = ann }
}

// WithToolHidden hides a deprecated/alias tool from tools/list while keeping it callable.
func WithToolHidden(hidden bool) ToolOption {
	return func(rt *registeredTool) { rt.hidden = hidden }
}

// PromptOption customizes prompt registration metadata.
type PromptOption func(*registeredPrompt)

// WithPromptTitle sets the optional human-friendly MCP prompt title.
func WithPromptTitle(title string) PromptOption {
	return func(rp *registeredPrompt) { rp.title = title }
}

var mcpLogLevels = []string{
	"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency",
}

var secretKeySubstrings = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey",
	"authorization", "bearer", "private_key", "privatekey", "seed", "otp", "passphrase",
}

var bearerValuePattern = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)

// Server is a Go implementation of rcarmo/umcp's MCPServer core.
type Server struct {
	Name        string
	Version     string
	Title       string
	Description string
	WebsiteURL  string
	Icons       []Icon

	Logger *slog.Logger

	// Lifecycle / security / extension hooks matching rcarmo/umcp.
	InstructionsFunc             func(ctx context.Context) string
	AuthenticateFunc             func(ctx context.Context, method, path string, headers map[string]string, peer string) (*Principal, context.Context, error)
	AuthorizeFunc                func(ctx context.Context, principal *Principal, rpcMethod string, toolName string) (bool, error)
	HTTPRouteFunc                func(ctx context.Context, method, path string, headers map[string]string, body []byte, peer string) (*HTTPResponse, error)
	HTTPBodyRoute                *HTTPBodyRoute
	FallbackHTTPHandler          http.Handler
	WWWAuthenticateChallengeFunc func() string
	ForbiddenChallengeFunc       func(principal *Principal) string

	// MCP 2026-07-28 & extension hooks (e.g. io.modelcontextprotocol/files).
	EnableModern2026         bool
	ServerDiscoverFunc       func(ctx context.Context) map[string]any
	ToolVisibilityFunc       func(ctx context.Context, toolName string, params map[string]any) bool
	ToolsCallInterceptorFunc func(ctx context.Context, params map[string]any) (result map[string]any, rpcErr *RPCError, handled bool)

	// Tunables matching umcp defaults.
	DefaultListPageSize    int
	MaxCompletionValues    int
	SessionTTL             time.Duration
	KeepaliveInterval      time.Duration
	RequestTimeout         time.Duration
	MaxSessions            int
	EventStoreMaxEvents    int
	EventStoreMaxBytes     int
	EventStoreTTL          time.Duration
	StreamableHTTPRetryMs  int
	ElicitationTimeout     time.Duration
	TrustProxyHeaders      bool

	mu                      sync.RWMutex
	tools                   map[string]*registeredTool
	prompts                 map[string]*registeredPrompt
	resources               map[string]*registeredResource
	resourceTemplates       []*registeredResourceTemplate
	completionProviders     map[[3]string]CompletionProvider
	loggingLevel            string
	stdioClientCapabilities map[string]any

	subMu                sync.RWMutex
	globalSubscriptions  map[string]bool
	sessionSubscriptions map[string]map[string]bool

	reqMu          sync.Mutex
	activeRequests map[string]context.CancelFunc

	elicitMu      sync.Mutex
	elicitWaiters map[elicitationWaiterKey]chan map[string]any

	httpMu       sync.Mutex
	httpSessions map[string]*httpSession
	sseSessions  map[string]*legacySSESession

	stdioOutMu sync.Mutex
	stdioSink  func(line []byte)
}

// NewServer constructs a new Server with sensible defaults matching rcarmo/umcp.
func NewServer(name, version string) *Server {
	if name == "" {
		name = "MCPServer"
	}
	if version == "" {
		version = UMCPVersion
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	return &Server{
		Name:                  name,
		Version:               version,
		Logger:                logger,
		DefaultListPageSize:   50,
		MaxCompletionValues:   100,
		SessionTTL:            30 * time.Minute,
		KeepaliveInterval:     15 * time.Second,
		RequestTimeout:        60 * time.Second,
		MaxSessions:           1024,
		EventStoreMaxEvents:   256,
		EventStoreMaxBytes:    64 * 1024,
		EventStoreTTL:         300 * time.Second,
		StreamableHTTPRetryMs: 0,
		ElicitationTimeout:    300 * time.Second,
		tools:                 make(map[string]*registeredTool),
		prompts:               make(map[string]*registeredPrompt),
		resources:             make(map[string]*registeredResource),
		completionProviders:   make(map[[3]string]CompletionProvider),
		loggingLevel:          "info",
		globalSubscriptions:   make(map[string]bool),
		sessionSubscriptions:  make(map[string]map[string]bool),
		activeRequests:        make(map[string]context.CancelFunc),
		elicitWaiters:         make(map[elicitationWaiterKey]chan map[string]any),
		httpSessions:          make(map[string]*httpSession),
		sseSessions:           make(map[string]*legacySSESession),
	}
}

// RegisterTool registers a strongly-typed Go function as an MCP tool with automatic
// JSON Schema generation, strict parameter validation, stringy type coercion, and
// naming-convention annotation inference.
func RegisterTool[In any, Out any](
	s *Server,
	name string,
	description string,
	handler func(ctx context.Context, args In) (Out, error),
	opts ...ToolOption,
) {
	var zeroIn In
	inType := reflect.TypeOf(zeroIn)
	var schema map[string]any
	if inType == nil || (inType.Kind() == reflect.Struct && inType.NumField() == 0) {
		schema = EmptyObjectSchema()
	} else {
		schema = SchemaFromType(inType, true)
	}
	if description == "" {
		description = "Execute " + name + " tool"
	}

	rt := &registeredTool{
		name:        name,
		description: description,
		inputSchema: schema,
		annotations: InferToolAnnotations(name),
		invoke: func(ctx context.Context, rawArgs map[string]any) (any, error) {
			decoded, err := DecodeAndValidateArgs[In](rawArgs, schema)
			if err != nil {
				return nil, &paramValidationError{msg: err.Error()}
			}
			return handler(ctx, decoded)
		},
	}
	for _, opt := range opts {
		opt(rt)
	}
	s.mu.Lock()
	s.tools[name] = rt
	s.mu.Unlock()
}

// RegisterRawTool registers a tool with an explicit JSON Schema (e.g. x-mcp-file extension schemas).
func (s *Server) RegisterRawTool(
	name string,
	description string,
	inputSchema map[string]any,
	handler func(ctx context.Context, rawArgs map[string]any) (any, error),
	opts ...ToolOption,
) {
	if inputSchema == nil {
		inputSchema = EmptyObjectSchema()
	}
	rt := &registeredTool{
		name:        name,
		description: description,
		inputSchema: inputSchema,
		annotations: InferToolAnnotations(name),
		invoke:      handler,
	}
	for _, opt := range opts {
		opt(rt)
	}
	s.mu.Lock()
	s.tools[name] = rt
	s.mu.Unlock()
}

// UnregisterTool removes a registered tool by name.
func (s *Server) UnregisterTool(name string) bool {
	s.mu.Lock()
	_, existed := s.tools[name]
	delete(s.tools, name)
	s.mu.Unlock()
	return existed
}

// RegisterPrompt registers a strongly-typed Go function as an MCP prompt template.
func RegisterPrompt[In any](
	s *Server,
	name string,
	description string,
	categories []string,
	handler func(ctx context.Context, args In) (any, error),
	opts ...PromptOption,
) {
	var zeroIn In
	inType := reflect.TypeOf(zeroIn)
	var schema map[string]any
	if inType == nil || (inType.Kind() == reflect.Struct && inType.NumField() == 0) {
		schema = EmptyObjectSchema()
	} else {
		schema = SchemaFromType(inType, true)
	}
	argsList := PromptArgumentsFromType(inType)
	if description == "" {
		description = "Prompt template " + name
	}
	cleanCats := normalizeCategories(categories)
	if len(cleanCats) == 0 {
		cleanCats = extractCategoriesFromDoc(description)
	}

	rp := &registeredPrompt{
		name:        name,
		description: description,
		categories:  cleanCats,
		arguments:   argsList,
		inputSchema: schema,
		invoke: func(ctx context.Context, rawArgs map[string]any) (any, error) {
			decoded, err := DecodeAndValidateArgs[In](rawArgs, schema)
			if err != nil {
				return nil, &paramValidationError{msg: err.Error()}
			}
			return handler(ctx, decoded)
		},
	}
	for _, opt := range opts {
		opt(rp)
	}
	s.mu.Lock()
	s.prompts[name] = rp
	s.mu.Unlock()
}

// RegisterResource registers a static MCP resource.
func (s *Server) RegisterResource(
	uri, name, title, description, mimeType string,
	read func(ctx context.Context, uri string) ([]ResourceContent, error),
) {
	if mimeType == "" {
		mimeType = "text/plain"
	}
	s.mu.Lock()
	s.resources[uri] = &registeredResource{
		uri:         uri,
		name:        name,
		title:       title,
		description: description,
		mimeType:    mimeType,
		read:        read,
	}
	s.mu.Unlock()
}

// RegisterResourceTemplate registers a parameterized URI template resource.
// Supports {param} (single path segment) and {param+} (multi-segment path suffix).
func (s *Server) RegisterResourceTemplate(
	uriTemplate, name, title, description, mimeType string,
	read func(ctx context.Context, uri string, params map[string]string) ([]ResourceContent, error),
) error {
	pat, params, err := compileURITemplate(uriTemplate)
	if err != nil {
		return err
	}
	if mimeType == "" {
		mimeType = "text/plain"
	}
	props := make(map[string]any, len(params))
	for _, p := range params {
		props[p] = map[string]any{"type": "string"}
	}
	inSchema := map[string]any{
		"type":                 "object",
		"properties":           props,
		"required":             params,
		"additionalProperties": false,
	}
	s.mu.Lock()
	s.resourceTemplates = append(s.resourceTemplates, &registeredResourceTemplate{
		uriTemplate: uriTemplate,
		name:        name,
		title:       title,
		description: description,
		mimeType:    mimeType,
		pattern:     pat,
		paramNames:  params,
		inputSchema: inSchema,
		read:        read,
	})
	s.mu.Unlock()
	return nil
}

// RegisterCompletionProvider registers a dynamic completion callback for a prompt or resource template argument.
func (s *Server) RegisterCompletionProvider(refType, refName, argumentName string, provider CompletionProvider) {
	s.mu.Lock()
	s.completionProviders[[3]string{refType, refName, argumentName}] = provider
	s.mu.Unlock()
}

type paramValidationError struct {
	msg string
}

func (e *paramValidationError) Error() string { return e.msg }

var templatePlaceholderRe = regexp.MustCompile(`\{([a-zA-Z0-9_]+)(\+?)\}`)

func compileURITemplate(tmpl string) (*regexp.Regexp, []string, error) {
	var b strings.Builder
	b.WriteString("^")
	var params []string
	last := 0
	for _, loc := range templatePlaceholderRe.FindAllStringSubmatchIndex(tmpl, -1) {
		b.WriteString(regexp.QuoteMeta(tmpl[last:loc[0]]))
		paramName := tmpl[loc[2]:loc[3]]
		greedy := tmpl[loc[4]:loc[5]] == "+"
		params = append(params, paramName)
		if greedy {
			b.WriteString("(.+)")
		} else {
			b.WriteString("([^/]+)")
		}
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(tmpl[last:]))
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, nil, err
	}
	return re, params, nil
}

func normalizeCategories(cats []string) []string {
	seen := make(map[string]bool, len(cats))
	var out []string
	for _, c := range cats {
		norm := strings.ToLower(strings.TrimSpace(c))
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

var (
	catLineRe    = regexp.MustCompile(`(?im)^\s*categor(?:y|ies):\s*(.+)$`)
	catBracketRe = regexp.MustCompile(`(?i)\[categor(?:y|ies):\s*([^\]]+)\]`)
)

func extractCategoriesFromDoc(doc string) []string {
	var raw []string
	for _, m := range catLineRe.FindAllStringSubmatch(doc, -1) {
		for _, tok := range strings.Split(m[1], ",") {
			raw = append(raw, tok)
		}
	}
	for _, m := range catBracketRe.FindAllStringSubmatch(doc, -1) {
		for _, tok := range strings.Split(m[1], ",") {
			raw = append(raw, tok)
		}
	}
	return normalizeCategories(raw)
}

func (s *Server) serverImplementation() map[string]any {
	info := map[string]any{
		"name":    s.Name,
		"version": s.Version,
	}
	if s.Title != "" {
		info["title"] = s.Title
	}
	if s.Description != "" {
		info["description"] = s.Description
	}
	if s.WebsiteURL != "" {
		info["websiteUrl"] = s.WebsiteURL
	}
	if len(s.Icons) > 0 {
		info["icons"] = s.Icons
	}
	return info
}

func (s *Server) hasCompletionSupport() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.completionProviders) > 0 || len(s.prompts) > 0 || len(s.resourceTemplates) > 0
}

func (s *Server) getInstructions(ctx context.Context) string {
	if s.InstructionsFunc != nil {
		return s.InstructionsFunc(ctx)
	}
	return "This server provides tool functionality via the Model Context Protocol."
}

func (s *Server) getConfig(ctx context.Context) map[string]any {
	caps := map[string]any{
		"tools": map[string]any{"listChanged": true},
		"prompts": map[string]any{
			"get":         true,
			"listChanged": true,
		},
		"resources": map[string]any{
			"subscribe":   true,
			"listChanged": true,
		},
		"logging": map[string]any{},
	}
	if s.hasCompletionSupport() {
		caps["completions"] = map[string]any{}
	}
	return map[string]any{
		"protocolVersion": SupportedProtocolVersions[0],
		"serverInfo":      s.serverImplementation(),
		"capabilities":    caps,
		"instructions":    s.getInstructions(ctx),
	}
}

// DiscoverTools returns the sorted list of non-hidden MCP tool definitions.
func (s *Server) DiscoverTools() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.tools))
	for name, rt := range s.tools {
		if !rt.hidden {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		rt := s.tools[name]
		item := map[string]any{
			"name":        rt.name,
			"description": rt.description,
			"inputSchema": rt.inputSchema,
		}
		if rt.title != "" {
			item["title"] = rt.title
		}
		if len(rt.icons) > 0 {
			item["icons"] = rt.icons
		}
		if rt.outputSchema != nil {
			item["outputSchema"] = rt.outputSchema
		}
		annMap := annotationsToMap(rt.annotations)
		if len(annMap) > 0 {
			item["annotations"] = annMap
		}
		out = append(out, item)
	}
	return out
}

func annotationsToMap(ann ToolAnnotations) map[string]any {
	m := map[string]any{}
	if ann.Title != "" {
		m["title"] = ann.Title
	}
	if ann.ReadOnlyHint != nil {
		m["readOnlyHint"] = *ann.ReadOnlyHint
	}
	if ann.DestructiveHint != nil {
		m["destructiveHint"] = *ann.DestructiveHint
	}
	if ann.IdempotentHint != nil {
		m["idempotentHint"] = *ann.IdempotentHint
	}
	if ann.OpenWorldHint != nil {
		m["openWorldHint"] = *ann.OpenWorldHint
	}
	return m
}

// DiscoverPrompts returns the sorted list of MCP prompt definitions (including both standard
// MCP 'arguments' and umcp's 'inputSchema' + 'categories').
func (s *Server) DiscoverPrompts() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.prompts))
	for name := range s.prompts {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		rp := s.prompts[name]
		item := map[string]any{
			"name":        rp.name,
			"description": rp.description,
			"inputSchema": rp.inputSchema,
			"categories":  rp.categories,
		}
		if len(rp.arguments) > 0 {
			item["arguments"] = rp.arguments
		}
		if rp.title != "" {
			item["title"] = rp.title
		}
		if len(rp.icons) > 0 {
			item["icons"] = rp.icons
		}
		out = append(out, item)
	}
	return out
}

// DiscoverResources returns the sorted list of static MCP resources.
func (s *Server) DiscoverResources() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	uris := make([]string, 0, len(s.resources))
	for uri := range s.resources {
		uris = append(uris, uri)
	}
	sort.Strings(uris)
	out := make([]map[string]any, 0, len(uris))
	for _, uri := range uris {
		rr := s.resources[uri]
		item := map[string]any{
			"uri":      rr.uri,
			"name":     rr.name,
			"mimeType": rr.mimeType,
		}
		if rr.title != "" {
			item["title"] = rr.title
		}
		if rr.description != "" {
			item["description"] = rr.description
		}
		if len(rr.annotations) > 0 {
			item["annotations"] = rr.annotations
		}
		out = append(out, item)
	}
	return out
}

// DiscoverResourceTemplates returns the sorted list of parameterized MCP resource templates.
func (s *Server) DiscoverResourceTemplates() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	copied := slices.Clone(s.resourceTemplates)
	sort.Slice(copied, func(i, j int) bool {
		if copied[i].uriTemplate != copied[j].uriTemplate {
			return copied[i].uriTemplate < copied[j].uriTemplate
		}
		return copied[i].name < copied[j].name
	})
	out := make([]map[string]any, 0, len(copied))
	for _, rt := range copied {
		item := map[string]any{
			"uriTemplate": rt.uriTemplate,
			"name":        rt.name,
			"mimeType":    rt.mimeType,
		}
		if rt.title != "" {
			item["title"] = rt.title
		}
		if rt.description != "" {
			item["description"] = rt.description
		}
		if len(rt.annotations) > 0 {
			item["annotations"] = rt.annotations
		}
		out = append(out, item)
	}
	return out
}

// ==== Pagination ====

func (s *Server) pageList(
	ctx context.Context,
	label string,
	items []map[string]any,
	resultKey string,
	identityKey string,
	params map[string]any,
) (map[string]any, error) {
	rawCursor, hasCursor := params["cursor"]
	rawPageSize, hasPageSize := params["pageSize"]
	if !hasCursor && !hasPageSize {
		return map[string]any{resultKey: items}, nil
	}

	pageSize := s.DefaultListPageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	if hasPageSize && rawPageSize != nil {
		ps, ok := asPositiveInt(rawPageSize)
		if !ok {
			return nil, errors.New("Invalid params: 'pageSize' must be a positive integer")
		}
		pageSize = ps
	}

	fingerprint := s.cursorFingerprint(ctx, label, items, identityKey)
	start := 0
	if hasCursor && rawCursor != nil {
		cursorStr, ok := rawCursor.(string)
		if !ok {
			return nil, errors.New("Invalid params: 'cursor' must be a string")
		}
		decodedOffset, err := decodeCursor(cursorStr, label, fingerprint)
		if err != nil {
			return nil, err
		}
		start = decodedOffset
	}

	if start > len(items) {
		start = len(items)
	}
	end := start + pageSize
	if end > len(items) {
		end = len(items)
	}
	page := items[start:end]
	result := map[string]any{resultKey: page}
	if end < len(items) {
		result["nextCursor"] = encodeCursor(label, end, fingerprint)
	}
	return result, nil
}

func (s *Server) cursorFingerprint(ctx context.Context, label string, items []map[string]any, key string) string {
	var b strings.Builder
	b.WriteString(GetRequestContext(ctx).Principal)
	b.WriteByte('\n')
	b.WriteString(label)
	for _, it := range items {
		b.WriteByte('\n')
		b.WriteString(fmt.Sprint(it[key]))
	}
	return base64.RawURLEncoding.EncodeToString([]byte(b.String()))
}

type cursorPayload struct {
	V int    `json:"v"`
	L string `json:"l"`
	O int    `json:"o"`
	F string `json:"f"`
}

func encodeCursor(label string, offset int, fingerprint string) string {
	raw, _ := json.Marshal(cursorPayload{V: 1, L: label, O: offset, F: fingerprint})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(cursor, label, fingerprint string) (int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, errors.New("Invalid cursor")
	}
	var p cursorPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return 0, errors.New("Invalid cursor")
	}
	if p.V != 1 || p.L != label || p.O < 0 || p.F != fingerprint {
		return 0, errors.New("Invalid cursor")
	}
	return p.O, nil
}

func asPositiveInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, n > 0
	case int64:
		return int(n), n > 0
	case float64:
		if math.Trunc(n) != n || n <= 0 || math.IsInf(n, 0) || math.IsNaN(n) {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i <= 0 {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

// ==== JSON-RPC 2.0 Dispatch ====

// ProcessRequest parses and executes a single JSON-RPC 2.0 message.
// Returns nil when the input is a notification or client response that requires no reply body.
func (s *Server) ProcessRequest(ctx context.Context, inputData []byte, baseRC RequestContext) map[string]any {
	var rawAny any
	dec := json.NewDecoder(strings.NewReader(string(inputData)))
	dec.UseNumber()
	if err := dec.Decode(&rawAny); err != nil {
		return createErrorResponse(nil, ErrCodeParseError, "Parse error", nil)
	}
	if dec.More() {
		return createErrorResponse(nil, ErrCodeParseError, "Parse error", nil)
	}

	req, ok := rawAny.(map[string]any)
	if !ok {
		return createErrorResponse(nil, ErrCodeInvalidRequest, "Invalid Request: top-level JSON value must be an object", nil)
	}

	jsonrpc, _ := req["jsonrpc"].(string)
	requestID, hasID := req["id"]
	if hasID && !isValidJSONRPCID(requestID) {
		return createErrorResponse(nil, ErrCodeInvalidRequest, "Invalid Request: invalid id", nil)
	}
	if jsonrpc != "2.0" {
		return createErrorResponse(requestID, ErrCodeInvalidRequest, "Invalid Request: Not a JSON-RPC 2.0 request", nil)
	}

	rawMethod, hasMethod := req["method"]
	if !hasMethod || rawMethod == nil {
		if _, hasRes := req["result"]; hasRes || req["error"] != nil {
			if isValidJSONRPCResponse(req) {
				return nil
			}
			return createErrorResponse(requestID, ErrCodeInvalidRequest, "Invalid Request: malformed response", nil)
		}
		return createErrorResponse(requestID, ErrCodeInvalidRequest, "Invalid Request: method must be a string", nil)
	}
	method, ok := rawMethod.(string)
	if !ok {
		return createErrorResponse(requestID, ErrCodeInvalidRequest, "Invalid Request: method must be a string", nil)
	}

	params := map[string]any{}
	if rawParams, exists := req["params"]; exists && rawParams != nil {
		pm, isMap := rawParams.(map[string]any)
		if !isMap {
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: expected an object", nil)
		}
		params = pm
	}

	var progressToken any
	if meta, isMap := params["_meta"].(map[string]any); isMap {
		if tok, hasTok := meta["progressToken"]; hasTok && tok != nil {
			if !isValidToken(tok) {
				return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: '_meta.progressToken' must be a string or integer", nil)
			}
			progressToken = tok
		}
	}

	if method == "notifications/cancelled" {
		cancelID := params["requestId"]
		if cancelID != nil && !isValidJSONRPCID(cancelID) {
			if !hasID {
				return nil
			}
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'requestId' must be a string, integer, or null", nil)
		}
		if cancelID != nil {
			s.cancelActiveRequest(fmt.Sprint(cancelID))
		}
		return nil
	}
	if method == "notifications/initialized" {
		return nil
	}

	rc := baseRC
	rc.RequestID = requestID
	rc.ProgressToken = progressToken
	rc.ProgressFunc = func(progress float64, total *float64, message string) {
		s.sendProgressNotification(rc, progress, total, message)
	}

	reqCtx, cancel := context.WithCancel(WithRequestContext(ctx, rc))
	reqKey := ""
	if hasID && requestID != nil {
		reqKey = fmt.Sprint(requestID)
		s.reqMu.Lock()
		s.activeRequests[reqKey] = cancel
		s.reqMu.Unlock()
	}
	defer func() {
		cancel()
		if reqKey != "" {
			s.reqMu.Lock()
			delete(s.activeRequests, reqKey)
			s.reqMu.Unlock()
		}
	}()

	var resp map[string]any
	switch method {
	case "initialize":
		resp = s.handleInitialize(reqCtx, requestID, params)
	case "server/discover":
		if !s.EnableModern2026 || GetRequestContext(reqCtx).ProtocolVersion != StatelessProtocolVersion {
			resp = createErrorResponse(requestID, ErrCodeMethodNotFound, "Method not found: server/discover", nil)
		} else if s.ServerDiscoverFunc != nil {
			resp = createSuccessResponse(requestID, s.ServerDiscoverFunc(reqCtx))
		} else {
			resp = createSuccessResponse(requestID, map[string]any{
				"resultType":        "complete",
				"ttlMs":             0,
				"cacheScope":        "private",
				"instructions":      s.getInstructions(reqCtx),
				"supportedVersions": append([]string{StatelessProtocolVersion}, SupportedProtocolVersions...),
				"capabilities":      map[string]any{"tools": map[string]any{}},
			})
		}
	case "ping":
		if !hasID {
			return nil
		}
		resp = createSuccessResponse(requestID, map[string]any{})
	case "tools/list":
		resp = s.handleToolsList(reqCtx, requestID, params)
	case "tools/call":
		resp = s.handleToolsCall(reqCtx, requestID, params)
	case "prompts/list":
		resp = s.handlePromptsList(reqCtx, requestID, params)
	case "prompts/get":
		resp = s.handlePromptsGet(reqCtx, requestID, params)
	case "resources/list":
		resp = s.handleResourcesList(reqCtx, requestID, params)
	case "resources/templates/list":
		resp = s.handleResourceTemplatesList(reqCtx, requestID, params)
	case "resources/read":
		resp = s.handleResourcesRead(reqCtx, requestID, params)
	case "resources/subscribe":
		resp = s.handleResourcesSubscribe(reqCtx, requestID, params)
	case "resources/unsubscribe":
		resp = s.handleResourcesUnsubscribe(reqCtx, requestID, params)
	case "completion/complete":
		resp = s.handleCompletionComplete(reqCtx, requestID, params)
	case "logging/setLevel":
		resp = s.handleLoggingSetLevel(reqCtx, requestID, params)
	default:
		if !hasID {
			return nil
		}
		resp = createErrorResponse(requestID, ErrCodeMethodNotFound, "Method not found: "+method, nil)
	}

	if !hasID {
		return nil
	}
	if errors.Is(reqCtx.Err(), context.Canceled) {
		return createErrorResponse(requestID, ErrCodeRequestCancelled, "Request cancelled", nil)
	}
	return resp
}

func (s *Server) cancelActiveRequest(reqKey string) {
	s.reqMu.Lock()
	cancel := s.activeRequests[reqKey]
	s.reqMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) handleInitialize(ctx context.Context, requestID any, params map[string]any) map[string]any {
	if GetRequestContext(ctx).Transport == "stdio" {
		caps, _ := params["capabilities"].(map[string]any)
		s.mu.Lock()
		s.stdioClientCapabilities = caps
		s.mu.Unlock()
	}
	cfg := s.getConfig(ctx)
	proposed, _ := params["protocolVersion"].(string)
	cfg["protocolVersion"] = ExactOrFallback(proposed, SupportedProtocolVersions[0])
	return createSuccessResponse(requestID, cfg)
}

func (s *Server) handleToolsList(ctx context.Context, requestID any, params map[string]any) map[string]any {
	tools := s.DiscoverTools()
	if s.ToolVisibilityFunc != nil {
		filtered := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			tName, _ := t["name"].(string)
			if s.ToolVisibilityFunc(ctx, tName, params) {
				filtered = append(filtered, t)
			}
		}
		tools = filtered
	}
	res, err := s.pageList(ctx, "tools", tools, "tools", "name", params)
	if err != nil {
		return createErrorResponse(requestID, ErrCodeInvalidParams, err.Error(), nil)
	}
	if GetRequestContext(ctx).ProtocolVersion == StatelessProtocolVersion {
		res["resultType"] = "complete"
		res["ttlMs"] = 0
		res["cacheScope"] = "private"
	}
	return createSuccessResponse(requestID, res)
}

func (s *Server) handleToolsCall(ctx context.Context, requestID any, params map[string]any) map[string]any {
	if s.ToolsCallInterceptorFunc != nil {
		res, rpcErr, handled := s.ToolsCallInterceptorFunc(ctx, params)
		if handled {
			if rpcErr != nil {
				return createErrorResponse(requestID, rpcErr.Code, rpcErr.Message, rpcErr.Data)
			}
			return createSuccessResponse(requestID, res)
		}
	}

	toolName, _ := params["name"].(string)
	if toolName == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Missing 'name' parameter", nil)
	}

	s.mu.RLock()
	rt, exists := s.tools[toolName]
	s.mu.RUnlock()
	if !exists {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Unknown tool: "+toolName, nil)
	}

	var rawArgs map[string]any
	if rawA, hasArgs := params["arguments"]; hasArgs && rawA != nil {
		am, ok := rawA.(map[string]any)
		if !ok {
			return s.toolCallFailure(ctx, requestID, ErrCodeInvalidParams, "Invalid params: 'arguments' must be an object")
		}
		rawArgs = am
	}

	out, err := rt.invoke(ctx, rawArgs)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return createErrorResponse(requestID, ErrCodeRequestCancelled, "Request cancelled", nil)
		}
		var pvErr *paramValidationError
		if errors.As(err, &pvErr) {
			return s.toolCallFailure(ctx, requestID, ErrCodeInvalidParams, pvErr.Error())
		}
		var toolErr *ToolError
		if errors.As(err, &toolErr) {
			return s.toolCallFailure(ctx, requestID, ErrCodeInternalError, toolErr.Message)
		}
		s.Logger.Error("tool execution error", "tool", toolName, "err", SanitizeLogData(err.Error()))
		msg := s.remoteSafeFailure(ctx, "Tool execution failed", fmt.Sprintf("Tool execution error for %s: %v", toolName, err))
		return s.toolCallFailure(ctx, requestID, ErrCodeInternalError, msg)
	}

	formatted, err := formatToolOutput(out, GetRequestContext(ctx).ProtocolVersion)
	if err != nil {
		s.Logger.Error("tool output formatting failed", "tool", toolName, "err", err)
		return createErrorResponse(requestID, ErrCodeInternalError, "Tool output validation failed", nil)
	}
	return createSuccessResponse(requestID, formatted)
}

func (s *Server) toolCallFailure(ctx context.Context, requestID any, code int, message string) map[string]any {
	if ProtocolVersionAtLeast(GetRequestContext(ctx).ProtocolVersion, "2025-11-25") {
		return createSuccessResponse(requestID, map[string]any{
			"content": []map[string]any{TextContent(message)},
			"isError": true,
		})
	}
	return createErrorResponse(requestID, code, message, nil)
}

func formatToolOutput(out any, protocolVersion string) (map[string]any, error) {
	switch v := out.(type) {
	case ToolResult:
		return v.ToWire(protocolVersion)
	case *ToolResult:
		if v == nil {
			return map[string]any{"content": []map[string]any{TextContent("")}}, nil
		}
		return v.ToWire(protocolVersion)
	case string:
		return map[string]any{
			"content": []map[string]any{TextContent(v)},
		}, nil
	default:
		encoded, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return nil, err
		}
		result := map[string]any{
			"content": []map[string]any{TextContent(string(encoded))},
		}
		var structured any
		if err := json.Unmarshal(encoded, &structured); err == nil {
			if obj, isObj := structured.(map[string]any); isObj {
				result["structuredContent"] = obj
			}
		}
		return result, nil
	}
}

func (s *Server) handlePromptsList(ctx context.Context, requestID any, params map[string]any) map[string]any {
	res, err := s.pageList(ctx, "prompts", s.DiscoverPrompts(), "prompts", "name", params)
	if err != nil {
		return createErrorResponse(requestID, ErrCodeInvalidParams, err.Error(), nil)
	}
	return createSuccessResponse(requestID, res)
}

func (s *Server) handlePromptsGet(ctx context.Context, requestID any, params map[string]any) map[string]any {
	promptName, _ := params["name"].(string)
	if promptName == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Missing required parameter 'name'", nil)
	}

	s.mu.RLock()
	rp, exists := s.prompts[promptName]
	s.mu.RUnlock()
	if !exists {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Unknown prompt: "+promptName, nil)
	}

	rawArgs := map[string]any{}
	if rawA, has := params["arguments"]; has && rawA != nil {
		am, ok := rawA.(map[string]any)
		if !ok {
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'arguments' must be an object", nil)
		}
		rawArgs = am
	}

	ret, err := rp.invoke(ctx, rawArgs)
	if err != nil {
		var pvErr *paramValidationError
		if errors.As(err, &pvErr) {
			return createErrorResponse(requestID, ErrCodeInvalidParams, pvErr.Error(), nil)
		}
		var toolErr *ToolError
		if errors.As(err, &toolErr) {
			return createErrorResponse(requestID, ErrCodeInternalError, toolErr.Message, nil)
		}
		msg := s.remoteSafeFailure(ctx, "Prompt execution failed", fmt.Sprintf("Prompt execution error: %v", err))
		return createErrorResponse(requestID, ErrCodeInternalError, msg, nil)
	}

	body := map[string]any{
		"description": rp.description,
	}
	if len(rp.categories) > 0 {
		body["categories"] = rp.categories
	}

	switch v := ret.(type) {
	case string:
		body["messages"] = []PromptMessage{
			{Role: "user", Content: TextContent(v)},
		}
	case []PromptMessage:
		body["messages"] = v
	case PromptResult:
		if v.Description != "" {
			body["description"] = v.Description
		}
		if len(v.Categories) > 0 {
			body["categories"] = v.Categories
		}
		body["messages"] = v.Messages
		if len(v.Metadata) > 0 {
			body["metadata"] = v.Metadata
		}
	default:
		enc, _ := json.Marshal(v)
		body["messages"] = []PromptMessage{
			{Role: "user", Content: TextContent(string(enc))},
		}
	}

	return createSuccessResponse(requestID, body)
}

func (s *Server) handleResourcesList(ctx context.Context, requestID any, params map[string]any) map[string]any {
	res, err := s.pageList(ctx, "resources", s.DiscoverResources(), "resources", "uri", params)
	if err != nil {
		return createErrorResponse(requestID, ErrCodeInvalidParams, err.Error(), nil)
	}
	return createSuccessResponse(requestID, res)
}

func (s *Server) handleResourceTemplatesList(ctx context.Context, requestID any, params map[string]any) map[string]any {
	res, err := s.pageList(ctx, "resourceTemplates", s.DiscoverResourceTemplates(), "resourceTemplates", "uriTemplate", params)
	if err != nil {
		return createErrorResponse(requestID, ErrCodeInvalidParams, err.Error(), nil)
	}
	return createSuccessResponse(requestID, res)
}

func (s *Server) handleResourcesRead(ctx context.Context, requestID any, params map[string]any) map[string]any {
	uri, _ := params["uri"].(string)
	if uri == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Missing required parameter 'uri'", nil)
	}

	s.mu.RLock()
	staticRes, hasStatic := s.resources[uri]
	templates := slices.Clone(s.resourceTemplates)
	s.mu.RUnlock()

	if hasStatic {
		contents, err := staticRes.read(ctx, uri)
		if err != nil {
			return s.resourceReadError(ctx, requestID, uri, err)
		}
		return createSuccessResponse(requestID, map[string]any{
			"contents": normalizeResourceContents(uri, staticRes.mimeType, contents),
		})
	}

	for _, tmpl := range templates {
		matches := tmpl.pattern.FindStringSubmatch(uri)
		if matches == nil {
			continue
		}
		extracted := make(map[string]string, len(tmpl.paramNames))
		for i, name := range tmpl.paramNames {
			val := matches[i+1]
			if unescaped, err := url.PathUnescape(val); err == nil {
				val = unescaped
			}
			extracted[name] = val
		}
		contents, err := tmpl.read(ctx, uri, extracted)
		if err != nil {
			return s.resourceReadError(ctx, requestID, uri, err)
		}
		return createSuccessResponse(requestID, map[string]any{
			"contents": normalizeResourceContents(uri, tmpl.mimeType, contents),
		})
	}

	return createErrorResponse(requestID, ErrCodeResourceNotFound, "Resource not found: "+uri, map[string]any{"uri": uri})
}

var ErrResourceUnknown = errors.New("resource not found")

func (s *Server) resourceReadError(ctx context.Context, requestID any, uri string, err error) map[string]any {
	if errors.Is(err, ErrResourceUnknown) {
		return createErrorResponse(requestID, ErrCodeResourceNotFound, "Resource not found: "+uri, map[string]any{"uri": uri})
	}
	var toolErr *ToolError
	if errors.As(err, &toolErr) {
		return createErrorResponse(requestID, ErrCodeInternalError, toolErr.Message, nil)
	}
	msg := s.remoteSafeFailure(ctx, "Resource read failed", fmt.Sprintf("Resource read failed: %v", err))
	return createErrorResponse(requestID, ErrCodeInternalError, msg, nil)
}

func normalizeResourceContents(defaultURI, defaultMime string, items []ResourceContent) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		uri := it.URI
		if uri == "" {
			uri = defaultURI
		}
		mime := it.MimeType
		if mime == "" {
			mime = defaultMime
		}
		entry := map[string]any{
			"uri":      uri,
			"mimeType": mime,
		}
		if it.IsBinary {
			entry["blob"] = it.Blob
		} else {
			entry["text"] = it.Text
		}
		out = append(out, entry)
	}
	return out
}

func (s *Server) handleResourcesSubscribe(ctx context.Context, requestID any, params map[string]any) map[string]any {
	uri, _ := params["uri"].(string)
	if uri == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Missing required parameter 'uri'", nil)
	}
	sessionID := GetRequestContext(ctx).SessionID
	s.subMu.Lock()
	if sessionID != "" {
		if s.sessionSubscriptions[sessionID] == nil {
			s.sessionSubscriptions[sessionID] = make(map[string]bool)
		}
		s.sessionSubscriptions[sessionID][uri] = true
	} else {
		s.globalSubscriptions[uri] = true
	}
	s.subMu.Unlock()
	return createSuccessResponse(requestID, map[string]any{})
}

func (s *Server) handleResourcesUnsubscribe(ctx context.Context, requestID any, params map[string]any) map[string]any {
	uri, _ := params["uri"].(string)
	if uri == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Missing required parameter 'uri'", nil)
	}
	sessionID := GetRequestContext(ctx).SessionID
	s.subMu.Lock()
	if sessionID != "" {
		delete(s.sessionSubscriptions[sessionID], uri)
	} else {
		delete(s.globalSubscriptions, uri)
	}
	s.subMu.Unlock()
	return createSuccessResponse(requestID, map[string]any{})
}

func (s *Server) handleCompletionComplete(ctx context.Context, requestID any, params map[string]any) map[string]any {
	ref, ok := params["ref"].(map[string]any)
	if !ok {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'ref' must be an object", nil)
	}
	argObj, ok := params["argument"].(map[string]any)
	if !ok {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'argument' must be an object", nil)
	}
	argName, _ := argObj["name"].(string)
	if argName == "" {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'argument.name' must be a non-empty string", nil)
	}
	prefix := ""
	if v, exists := argObj["value"]; exists && v != nil {
		prefix = fmt.Sprint(v)
	}

	limit := s.MaxCompletionValues
	if rawMax, has := params["maxValues"]; has && rawMax != nil {
		mv, valid := asPositiveInt(rawMax)
		if !valid {
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid params: 'maxValues' must be a positive integer", nil)
		}
		if mv < limit {
			limit = mv
		}
	}

	ctxArgs := map[string]string{}
	if ctxObj, ok := params["context"].(map[string]any); ok {
		if rawCA, ok := ctxObj["arguments"].(map[string]any); ok {
			for k, v := range rawCA {
				ctxArgs[k] = fmt.Sprint(v)
			}
		}
	}

	refType, _ := ref["type"].(string)
	var refName string
	var inSchema map[string]any

	s.mu.RLock()
	switch refType {
	case "ref/prompt":
		refName, _ = ref["name"].(string)
		rp, exists := s.prompts[refName]
		if !exists {
			s.mu.RUnlock()
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Unknown prompt ref: "+refName, nil)
		}
		inSchema = rp.inputSchema
	case "ref/resource":
		ident, _ := ref["uri"].(string)
		if ident == "" {
			ident, _ = ref["uriTemplate"].(string)
		}
		if ident == "" {
			ident, _ = ref["name"].(string)
		}
		var matched *registeredResourceTemplate
		for _, rt := range s.resourceTemplates {
			if ident == rt.uriTemplate || ident == rt.name {
				matched = rt
				break
			}
		}
		if matched == nil {
			s.mu.RUnlock()
			return createErrorResponse(requestID, ErrCodeInvalidParams, "Unknown resource template ref: "+ident, nil)
		}
		refName = matched.uriTemplate
		inSchema = matched.inputSchema
	default:
		s.mu.RUnlock()
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid completion ref: unsupported ref type", nil)
	}
	provider := s.completionProviders[[3]string{refType, refName, argName}]
	s.mu.RUnlock()

	props, _ := inSchema["properties"].(map[string]any)
	propSchema, hasArg := props[argName].(map[string]any)
	if !hasArg {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Unknown completion argument: "+argName, nil)
	}

	var candidates []string
	candidates = append(candidates, schemaStringList(propSchema["enum"])...)

	var providedTotal *int
	var providedHasMore *bool
	if provider != nil {
		cr, err := provider(ctx, prefix, ctxArgs)
		if err != nil {
			return createErrorResponse(requestID, ErrCodeInternalError, "Completion provider failed", nil)
		}
		candidates = append(candidates, cr.Values...)
		providedTotal = cr.Total
		providedHasMore = cr.HasMore
	}

	seen := make(map[string]bool)
	var filtered []string
	for _, c := range candidates {
		if prefix != "" && !strings.HasPrefix(c, prefix) {
			continue
		}
		if !seen[c] {
			seen[c] = true
			filtered = append(filtered, c)
		}
	}

	total := len(filtered)
	if providedTotal != nil && *providedTotal > total {
		total = *providedTotal
	}
	sliced := filtered
	if len(sliced) > limit {
		sliced = sliced[:limit]
	}
	hasMore := total > len(sliced)
	if providedHasMore != nil {
		hasMore = *providedHasMore
	}
	if sliced == nil {
		sliced = []string{}
	}

	comp := map[string]any{
		"values":  sliced,
		"hasMore": hasMore,
	}
	if total != len(sliced) || hasMore {
		comp["total"] = total
	}
	return createSuccessResponse(requestID, map[string]any{"completion": comp})
}

func (s *Server) handleLoggingSetLevel(_ context.Context, requestID any, params map[string]any) map[string]any {
	level, _ := params["level"].(string)
	level = strings.ToLower(strings.TrimSpace(level))
	if !slices.Contains(mcpLogLevels, level) {
		return createErrorResponse(requestID, ErrCodeInvalidParams, "Invalid log level: "+level, nil)
	}
	s.mu.Lock()
	s.loggingLevel = level
	s.mu.Unlock()
	return createSuccessResponse(requestID, map[string]any{})
}

// ==== Notifications & Sanitized Logging ====

// NotifyToolListChanged broadcasts notifications/tools/list_changed.
func (s *Server) NotifyToolListChanged() {
	s.broadcastNotification("notifications/tools/list_changed", nil, nil)
}

// NotifyPromptListChanged broadcasts notifications/prompts/list_changed.
func (s *Server) NotifyPromptListChanged() {
	s.broadcastNotification("notifications/prompts/list_changed", nil, nil)
}

// NotifyResourceListChanged broadcasts notifications/resources/list_changed.
func (s *Server) NotifyResourceListChanged() {
	s.broadcastNotification("notifications/resources/list_changed", nil, nil)
}

// NotifyResourceUpdated sends notifications/resources/updated to sessions subscribed to uri.
func (s *Server) NotifyResourceUpdated(uri string) {
	s.subMu.RLock()
	globalSub := s.globalSubscriptions[uri]
	var targetSessions []string
	for sid, set := range s.sessionSubscriptions {
		if set[uri] {
			targetSessions = append(targetSessions, sid)
		}
	}
	s.subMu.RUnlock()

	if !globalSub && len(targetSessions) == 0 {
		return
	}
	params := map[string]any{"uri": uri}
	if len(targetSessions) > 0 {
		s.broadcastNotification("notifications/resources/updated", params, targetSessions)
	}
	if globalSub {
		s.sendStdioNotification("notifications/resources/updated", params)
	}
}

// LogMessage sends a thresholded MCP notifications/message, recursively redacting secrets by default.
func (s *Server) LogMessage(ctx context.Context, level, loggerName string, data any, sanitize bool) {
	level = strings.ToLower(strings.TrimSpace(level))
	idx := slices.Index(mcpLogLevels, level)
	if idx < 0 {
		return
	}
	s.mu.RLock()
	minIdx := slices.Index(mcpLogLevels, s.loggingLevel)
	s.mu.RUnlock()
	if idx < minIdx {
		return
	}
	payloadData := data
	if sanitize {
		payloadData = SanitizeLogData(data)
	}
	params := map[string]any{
		"level": level,
		"data":  payloadData,
	}
	if loggerName != "" {
		params["logger"] = loggerName
	}
	rc := GetRequestContext(ctx)
	if rc.SessionID != "" {
		s.broadcastNotification("notifications/message", params, []string{rc.SessionID})
		return
	}
	if rc.Transport == "stdio" || rc.Transport == "" {
		s.sendStdioNotification("notifications/message", params)
	}
}

func (s *Server) sendProgressNotification(rc RequestContext, progress float64, total *float64, message string) {
	if rc.ProgressToken == nil || math.IsNaN(progress) || math.IsInf(progress, 0) || progress < 0 {
		return
	}
	params := map[string]any{
		"progressToken": rc.ProgressToken,
		"progress":      progress,
	}
	if total != nil && !math.IsNaN(*total) && !math.IsInf(*total, 0) && *total >= 0 {
		params["total"] = *total
	}
	if message != "" {
		clean := strings.ReplaceAll(message, "\x00", "")
		if len(clean) > 4096 {
			clean = clean[:4096]
		}
		params["message"] = clean
	}
	if rc.SessionID != "" {
		s.broadcastNotification("notifications/progress", params, []string{rc.SessionID})
		return
	}
	if rc.Transport == "stdio" {
		s.sendStdioNotification("notifications/progress", params)
	}
}

func (s *Server) broadcastNotification(method string, params map[string]any, targetSessions []string) {
	msg := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		msg["params"] = params
	}
	encoded, err := json.Marshal(msg)
	if err != nil {
		return
	}
	payloadText := string(encoded)

	s.pushHTTPNotification(payloadText, targetSessions)
	if targetSessions == nil {
		s.sendStdioNotificationRaw(encoded)
	}
}

func (s *Server) sendStdioNotification(method string, params map[string]any) {
	msg := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		msg["params"] = params
	}
	encoded, err := json.Marshal(msg)
	if err != nil {
		return
	}
	s.sendStdioNotificationRaw(encoded)
}

func (s *Server) sendStdioNotificationRaw(encoded []byte) {
	s.stdioOutMu.Lock()
	sink := s.stdioSink
	s.stdioOutMu.Unlock()
	if sink != nil {
		sink(encoded)
	}
}

// SanitizeLogData recursively redacts secret-looking keys and Bearer tokens.
func SanitizeLogData(data any) any {
	switch v := data.(type) {
	case string:
		return bearerValuePattern.ReplaceAllString(v, "Bearer [REDACTED]")
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			if looksLikeSecretKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = SanitizeLogData(val)
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, val := range v {
			if looksLikeSecretKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = bearerValuePattern.ReplaceAllString(val, "Bearer [REDACTED]")
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = SanitizeLogData(elem)
		}
		return out
	default:
		return data
	}
}

func looksLikeSecretKey(k string) bool {
	lower := strings.ToLower(k)
	for _, sub := range secretKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func (s *Server) remoteSafeFailure(ctx context.Context, publicMessage, detailedMessage string) string {
	switch GetRequestContext(ctx).Transport {
	case "streamable-http", "sse", "tcp":
		return publicMessage
	default:
		return detailedMessage
	}
}

func isValidJSONRPCID(v any) bool {
	if v == nil {
		return true
	}
	switch v.(type) {
	case string, int, int64, float64, json.Number:
		return true
	default:
		return false
	}
}

func isValidToken(v any) bool {
	switch v.(type) {
	case string, int, int64, float64, json.Number:
		return true
	default:
		return false
	}
}

func isValidJSONRPCResponse(req map[string]any) bool {
	id, hasID := req["id"]
	if !hasID || !isValidJSONRPCID(id) {
		return false
	}
	_, hasRes := req["result"]
	errVal, hasErr := req["error"]
	if hasRes == hasErr {
		return false
	}
	if !hasErr {
		return true
	}
	errMap, ok := errVal.(map[string]any)
	if !ok {
		return false
	}
	_, okMsg := errMap["message"].(string)
	return okMsg && isValidToken(errMap["code"])
}

func createSuccessResponse(requestID any, result any) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"result":  result,
		"id":      requestID,
	}
}

func createErrorResponse(requestID any, code int, message string, data any) map[string]any {
	errObj := map[string]any{
		"code":    code,
		"message": message,
	}
	if data != nil {
		errObj["data"] = data
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"error":   errObj,
		"id":      requestID,
	}
}
