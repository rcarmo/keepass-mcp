package umcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"
)

// ElicitationMinVersion is the minimum MCP protocol revision supporting form elicitation.
const ElicitationMinVersion = "2025-06-18"

var (
	// ErrElicitationUnsupported indicates the current client, protocol version, or transport
	// cannot answer form elicitation requests.
	ErrElicitationUnsupported = errors.New("umcp: client or transport does not support form elicitation")

	// ErrElicitationFailed indicates an elicitation request timed out, was cancelled,
	// or received an invalid/error reply from the client.
	ErrElicitationFailed = errors.New("umcp: elicitation request failed")
)

var validElicitationActions = []string{"accept", "decline", "cancel"}

var allowedElicitationPropKeys = map[string]map[string]bool{
	"string": {
		"type": true, "title": true, "description": true,
		"minLength": true, "maxLength": true, "pattern": true, "format": true,
		"default": true, "enum": true, "enumNames": true, "oneOf": true,
	},
	"number": {
		"type": true, "title": true, "description": true,
		"minimum": true, "maximum": true, "default": true,
	},
	"integer": {
		"type": true, "title": true, "description": true,
		"minimum": true, "maximum": true, "default": true,
	},
	"boolean": {
		"type": true, "title": true, "description": true, "default": true,
	},
	"array": {
		"type": true, "title": true, "description": true,
		"minItems": true, "maxItems": true, "items": true, "default": true,
	},
}

// ElicitationResult holds the user's answer to an elicitation/create request.
type ElicitationResult struct {
	Action  string         `json:"action"` // "accept", "decline", or "cancel"
	Content map[string]any `json:"content,omitempty"`
}

// Accepted reports whether the user accepted and submitted the form.
func (r ElicitationResult) Accepted() bool {
	return r.Action == "accept"
}

// ClientSupportsFormElicitation reports whether client capabilities and negotiated version
// support MCP form-mode elicitation (matching rcarmo/umcp's client_supports_form_elicitation).
func ClientSupportsFormElicitation(capabilities map[string]any, protocolVersion string) bool {
	if !ProtocolVersionAtLeast(protocolVersion, ElicitationMinVersion) {
		return false
	}
	if capabilities == nil {
		return false
	}
	rawElicit, exists := capabilities["elicitation"]
	if !exists || rawElicit == nil {
		return false
	}
	elicitMap, ok := rawElicit.(map[string]any)
	if !ok {
		return false
	}
	// Empty object {} means form mode (2025-06-18); 2025-11-25 may explicitly declare {"form": {}}.
	if len(elicitMap) == 0 {
		return true
	}
	_, hasForm := elicitMap["form"]
	return hasForm
}

// ValidateElicitationSchema checks that schema is a valid MCP form-mode requestedSchema
// (a flat object of string/number/integer/boolean/multi-select-enum primitives) and returns
// a sanitized shallow copy.
func ValidateElicitationSchema(schema map[string]any) (map[string]any, error) {
	if schema == nil || schema["type"] != "object" {
		return nil, errors.New("requestedSchema must be an object schema")
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil, errors.New("requestedSchema must define at least one property")
	}

	for name, rawProp := range props {
		if name == "" {
			return nil, errors.New("requestedSchema property names must be non-empty")
		}
		prop, isMap := rawProp.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("property %q: must be an object", name)
		}
		kind, _ := prop["type"].(string)
		allowed := allowedElicitationPropKeys[kind]
		if allowed == nil {
			return nil, fmt.Errorf("property %q: type must be string, number, integer, boolean, or array", name)
		}
		var extras []string
		for k := range prop {
			if !allowed[k] {
				extras = append(extras, k)
			}
		}
		if len(extras) > 0 {
			sort.Strings(extras)
			return nil, fmt.Errorf("property %q: unsupported keywords %v", name, extras)
		}

		switch kind {
		case "string":
			if _, err := extractEnumChoices(prop, "enum"); err != nil {
				return nil, fmt.Errorf("property %q: %w", name, err)
			}
			if _, err := extractEnumChoices(prop, "oneOf"); err != nil {
				return nil, fmt.Errorf("property %q: %w", name, err)
			}
		case "array":
			items, ok := prop["items"].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("property %q: arrays must define 'items'", name)
			}
			enumOpts, err1 := extractEnumChoices(items, "enum")
			if err1 != nil {
				return nil, fmt.Errorf("property %q: %w", name, err1)
			}
			anyOpts, err2 := extractEnumChoices(items, "anyOf")
			if err2 != nil {
				return nil, fmt.Errorf("property %q: %w", name, err2)
			}
			if enumOpts == nil && anyOpts == nil {
				return nil, fmt.Errorf("property %q: arrays must be multi-select enums ('items' with 'enum' or 'anyOf')", name)
			}
		}
	}

	if rawReq, hasReq := schema["required"]; hasReq && rawReq != nil {
		reqList, err := toStrictStringSlice(rawReq)
		if err != nil {
			return nil, errors.New("requestedSchema 'required' must be an array of strings")
		}
		for _, r := range reqList {
			if _, exists := props[r]; !exists {
				return nil, fmt.Errorf("requestedSchema 'required' references undefined property %q", r)
			}
		}
	}

	out := map[string]any{}
	for _, keep := range []string{"type", "properties", "required", "title", "description", "$schema"} {
		if v, exists := schema[keep]; exists {
			out[keep] = v
		}
	}
	return out, nil
}

// BuildElicitationRequest constructs the server-to-client elicitation/create JSON-RPC request.
func BuildElicitationRequest(requestID, message string, schema map[string]any, protocolVersion string) map[string]any {
	params := map[string]any{
		"message":         message,
		"requestedSchema": schema,
	}
	if ProtocolVersionAtLeast(protocolVersion, "2025-11-25") {
		params["mode"] = "form"
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "elicitation/create",
		"params":  params,
	}
}

// ParseElicitationResponse validates a client's JSON-RPC reply against requestedSchema.
func ParseElicitationResponse(msg map[string]any, schema map[string]any) (ElicitationResult, error) {
	if rawErr, hasErr := msg["error"]; hasErr && rawErr != nil {
		errMap, _ := rawErr.(map[string]any)
		return ElicitationResult{}, fmt.Errorf("%w: client rejected elicitation (%v: %v)", ErrElicitationFailed, errMap["code"], errMap["message"])
	}
	resMap, ok := msg["result"].(map[string]any)
	if !ok {
		return ElicitationResult{}, fmt.Errorf("%w: client sent invalid elicitation result", ErrElicitationFailed)
	}
	action, _ := resMap["action"].(string)
	if !slices.Contains(validElicitationActions, action) {
		return ElicitationResult{}, fmt.Errorf("%w: invalid elicitation action %q", ErrElicitationFailed, action)
	}
	if action != "accept" {
		return ElicitationResult{Action: action}, nil
	}

	rawContent, hasContent := resMap["content"]
	content := map[string]any{}
	if hasContent && rawContent != nil {
		cm, isMap := rawContent.(map[string]any)
		if !isMap {
			return ElicitationResult{}, fmt.Errorf("%w: accepted elicitation content must be an object", ErrElicitationFailed)
		}
		content = cm
	}

	props, _ := schema["properties"].(map[string]any)
	var unknown []string
	for k := range content {
		if _, exists := props[k]; !exists {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return ElicitationResult{}, fmt.Errorf("%w: unexpected elicited fields %v", ErrElicitationFailed, unknown)
	}

	reqFields, _ := toStrictStringSlice(schema["required"])
	var missing []string
	for _, rf := range reqFields {
		if _, exists := content[rf]; !exists {
			missing = append(missing, rf)
		}
	}
	if len(missing) > 0 {
		return ElicitationResult{}, fmt.Errorf("%w: missing required elicited fields %v", ErrElicitationFailed, missing)
	}

	copied := make(map[string]any, len(content))
	for name, val := range content {
		propSchema, _ := props[name].(map[string]any)
		if err := checkElicitedValue(name, val, propSchema); err != nil {
			return ElicitationResult{}, err
		}
		copied[name] = val
	}
	return ElicitationResult{
		Action:  "accept",
		Content: copied,
	}, nil
}

func checkElicitedValue(name string, val any, prop map[string]any) error {
	kind, _ := prop["type"].(string)
	switch kind {
	case "string":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: %s must be a string", ErrElicitationFailed, name)
		}
		choices, _ := extractEnumChoices(prop, "enum")
		if choices == nil {
			choices, _ = extractEnumChoices(prop, "oneOf")
		}
		if choices != nil && !slices.Contains(choices, s) {
			return fmt.Errorf("%w: %s must be one of the offered options", ErrElicitationFailed, name)
		}
		if minL, ok := asFloat(prop["minLength"]); ok && len(s) < int(minL) {
			return fmt.Errorf("%w: %s is shorter than minLength", ErrElicitationFailed, name)
		}
		if maxL, ok := asFloat(prop["maxLength"]); ok && len(s) > int(maxL) {
			return fmt.Errorf("%w: %s exceeds maxLength", ErrElicitationFailed, name)
		}
		return nil

	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%w: %s must be a boolean", ErrElicitationFailed, name)
		}
		return nil

	case "integer":
		num, ok := asFloat(val)
		if !ok || math.Trunc(num) != num {
			return fmt.Errorf("%w: %s must be an integer", ErrElicitationFailed, name)
		}
		if minV, hasMin := asFloat(prop["minimum"]); hasMin && num < minV {
			return fmt.Errorf("%w: %s is below minimum", ErrElicitationFailed, name)
		}
		if maxV, hasMax := asFloat(prop["maximum"]); hasMax && num > maxV {
			return fmt.Errorf("%w: %s exceeds maximum", ErrElicitationFailed, name)
		}
		return nil

	case "number":
		num, ok := asFloat(val)
		if !ok {
			return fmt.Errorf("%w: %s must be a number", ErrElicitationFailed, name)
		}
		if minV, hasMin := asFloat(prop["minimum"]); hasMin && num < minV {
			return fmt.Errorf("%w: %s is below minimum", ErrElicitationFailed, name)
		}
		if maxV, hasMax := asFloat(prop["maximum"]); hasMax && num > maxV {
			return fmt.Errorf("%w: %s exceeds maximum", ErrElicitationFailed, name)
		}
		return nil

	case "array":
		items, _ := prop["items"].(map[string]any)
		choices, _ := extractEnumChoices(items, "enum")
		if choices == nil {
			choices, _ = extractEnumChoices(items, "anyOf")
		}
		arr, err := toStrictStringSlice(val)
		if err != nil {
			return fmt.Errorf("%w: %s must be an array of strings", ErrElicitationFailed, name)
		}
		for _, item := range arr {
			if !slices.Contains(choices, item) {
				return fmt.Errorf("%w: %s contains invalid option %q", ErrElicitationFailed, name, item)
			}
		}
		if minI, ok := asFloat(prop["minItems"]); ok && len(arr) < int(minI) {
			return fmt.Errorf("%w: %s has fewer than minItems selections", ErrElicitationFailed, name)
		}
		if maxI, ok := asFloat(prop["maxItems"]); ok && len(arr) > int(maxI) {
			return fmt.Errorf("%w: %s exceeds maxItems selections", ErrElicitationFailed, name)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported property type %q", ErrElicitationFailed, kind)
	}
}

func extractEnumChoices(schema map[string]any, key string) ([]string, error) {
	raw, exists := schema[key]
	if !exists || raw == nil {
		return nil, nil
	}
	if key == "oneOf" || key == "anyOf" {
		var list []map[string]any
		switch v := raw.(type) {
		case []map[string]any:
			list = v
		case []any:
			for _, elem := range v {
				m, ok := elem.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("'%s' options must be objects with a string 'const'", key)
				}
				list = append(list, m)
			}
		default:
			return nil, fmt.Errorf("'%s' must be a non-empty list", key)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("'%s' must be a non-empty list", key)
		}
		out := make([]string, 0, len(list))
		for _, m := range list {
			c, ok := m["const"].(string)
			if !ok {
				return nil, fmt.Errorf("'%s' options must be objects with a string 'const'", key)
			}
			out = append(out, c)
		}
		return out, nil
	}

	strs, err := toStrictStringSlice(raw)
	if err != nil || len(strs) == 0 {
		return nil, fmt.Errorf("'%s' must be a non-empty list of strings", key)
	}
	return strs, nil
}

func toStrictStringSlice(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		return slices.Clone(v), nil
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, errors.New("expected string element")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, errors.New("expected array")
	}
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case interface{ Float64() (float64, error) }:
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

// ==== Server Elicitation Runtime Methods ====

type elicitationWaiterKey struct {
	sessionID string // "" for stdio
	requestID string
}

// CanElicit reports whether the active request's client and transport can answer a form-mode
// elicitation/create request right now (stdio with client capability, or Streamable HTTP session
// with client capability AND an open GET event stream).
func (s *Server) CanElicit(ctx context.Context) bool {
	rc := GetRequestContext(ctx)
	if !ProtocolVersionAtLeast(rc.ProtocolVersion, ElicitationMinVersion) {
		return false
	}
	switch rc.Transport {
	case "stdio":
		s.mu.RLock()
		caps := s.stdioClientCapabilities
		s.mu.RUnlock()
		return ClientSupportsFormElicitation(caps, rc.ProtocolVersion)

	case "streamable-http":
		if rc.SessionID == "" {
			return false
		}
		s.httpMu.Lock()
		sess := s.httpSessions[rc.SessionID]
		var caps map[string]any
		streamOpen := false
		if sess != nil {
			caps = sess.clientCapabilities
			streamOpen = sess.streamOpen
		}
		s.httpMu.Unlock()
		return streamOpen && ClientSupportsFormElicitation(caps, rc.ProtocolVersion)

	default:
		return false
	}
}

// Elicit sends an MCP form-mode elicitation/create request to the client and waits for the user's
// structured response (accept, decline, or cancel).
// Never ask for passwords, tokens, or secrets via Elicit.
func (s *Server) Elicit(ctx context.Context, message string, requestedSchema map[string]any, timeout time.Duration) (ElicitationResult, error) {
	cleanSchema, err := ValidateElicitationSchema(requestedSchema)
	if err != nil {
		return ElicitationResult{}, fmt.Errorf("%w: invalid requestedSchema: %v", ErrElicitationFailed, err)
	}
	if !s.CanElicit(ctx) {
		return ElicitationResult{}, ErrElicitationUnsupported
	}

	if timeout <= 0 {
		timeout = s.ElicitationTimeout
		if timeout <= 0 {
			timeout = 300 * time.Second
		}
	}

	rc := GetRequestContext(ctx)
	reqID := "umcp-elicit-" + newRandomHex(16)
	reqMsg := BuildElicitationRequest(reqID, message, cleanSchema, rc.ProtocolVersion)

	var reply map[string]any
	switch rc.Transport {
	case "stdio":
		reply, err = s.elicitStdio(ctx, reqID, reqMsg, timeout)
	case "streamable-http":
		reply, err = s.elicitStreamableHTTP(ctx, rc.SessionID, reqID, reqMsg, timeout)
	default:
		return ElicitationResult{}, ErrElicitationUnsupported
	}
	if err != nil {
		return ElicitationResult{}, err
	}
	return ParseElicitationResponse(reply, cleanSchema)
}

func (s *Server) registerElicitationWaiter(sessionID, requestID string) chan map[string]any {
	ch := make(chan map[string]any, 1)
	s.elicitMu.Lock()
	s.elicitWaiters[elicitationWaiterKey{sessionID: sessionID, requestID: requestID}] = ch
	s.elicitMu.Unlock()
	return ch
}

func (s *Server) removeElicitationWaiter(sessionID, requestID string) {
	s.elicitMu.Lock()
	delete(s.elicitWaiters, elicitationWaiterKey{sessionID: sessionID, requestID: requestID})
	s.elicitMu.Unlock()
}

func (s *Server) resolveElicitation(sessionID string, msg map[string]any) bool {
	rawID, exists := msg["id"]
	if !exists || rawID == nil {
		return false
	}
	reqID := fmt.Sprint(rawID)
	s.elicitMu.Lock()
	ch, ok := s.elicitWaiters[elicitationWaiterKey{sessionID: sessionID, requestID: reqID}]
	if ok {
		delete(s.elicitWaiters, elicitationWaiterKey{sessionID: sessionID, requestID: reqID})
	}
	s.elicitMu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- msg:
	default:
	}
	return true
}

func (s *Server) cancelAllSessionElicitations(sessionID string) {
	s.elicitMu.Lock()
	for k, ch := range s.elicitWaiters {
		if k.sessionID == sessionID {
			delete(s.elicitWaiters, k)
			close(ch)
		}
	}
	s.elicitMu.Unlock()
}

func cancelNotificationJSON(requestID, reason string) string {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/cancelled",
		"params": map[string]any{
			"requestId": requestID,
			"reason":    reason,
		},
	})
	return string(b)
}

func (s *Server) elicitStreamableHTTP(ctx context.Context, sessionID, reqID string, reqMsg map[string]any, timeout time.Duration) (map[string]any, error) {
	if sessionID == "" {
		return nil, ErrElicitationUnsupported
	}
	encodedReq, err := json.Marshal(reqMsg)
	if err != nil {
		return nil, err
	}

	waitCh := s.registerElicitationWaiter(sessionID, reqID)
	defer s.removeElicitationWaiter(sessionID, reqID)

	if !s.pushStreamableHTTPSessionMessage(sessionID, string(encodedReq)) {
		return nil, ErrElicitationUnsupported
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case reply, ok := <-waitCh:
		if !ok {
			return nil, fmt.Errorf("%w: session closed while waiting for elicitation response", ErrElicitationFailed)
		}
		return reply, nil

	case <-ctx.Done():
		_ = s.pushStreamableHTTPSessionMessage(sessionID, cancelNotificationJSON(reqID, "Request cancelled"))
		return nil, ctx.Err()

	case <-timer.C:
		_ = s.pushStreamableHTTPSessionMessage(sessionID, cancelNotificationJSON(reqID, "Elicitation timed out"))
		return nil, fmt.Errorf("%w: timed out waiting for client elicitation response", ErrElicitationFailed)
	}
}

func (s *Server) elicitStdio(ctx context.Context, reqID string, reqMsg map[string]any, timeout time.Duration) (map[string]any, error) {
	encodedReq, err := json.Marshal(reqMsg)
	if err != nil {
		return nil, err
	}

	s.stdioOutMu.Lock()
	hasSink := s.stdioSink != nil
	s.stdioOutMu.Unlock()
	if !hasSink {
		return nil, ErrElicitationUnsupported
	}

	waitCh := s.registerElicitationWaiter("", reqID)
	defer s.removeElicitationWaiter("", reqID)

	s.sendStdioNotificationRaw(encodedReq)

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case reply, ok := <-waitCh:
		if !ok {
			return nil, fmt.Errorf("%w: stdio closed while waiting for elicitation response", ErrElicitationFailed)
		}
		return reply, nil

	case <-ctx.Done():
		s.sendStdioNotificationRaw([]byte(cancelNotificationJSON(reqID, "Request cancelled")))
		return nil, ctx.Err()

	case <-timer.C:
		s.sendStdioNotificationRaw([]byte(cancelNotificationJSON(reqID, "Elicitation timed out")))
		return nil, fmt.Errorf("%w: timed out waiting for stdio elicitation response", ErrElicitationFailed)
	}
}
