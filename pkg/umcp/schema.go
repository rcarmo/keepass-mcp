package umcp

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// EmptyObjectSchema returns the strict empty inputSchema matching umcp.py.
func EmptyObjectSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{},
		"additionalProperties": false,
	}
}

// EmptyStruct can be used as the input type for zero-argument tools and prompts.
type EmptyStruct struct{}

// SchemaFromType generates a JSON Schema from a Go type via reflection.
func SchemaFromType(t reflect.Type, strictObject bool) map[string]any {
	if t == nil {
		return EmptyObjectSchema()
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Slice, reflect.Array:
		return map[string]any{
			"type":  "array",
			"items": SchemaFromType(t.Elem(), strictObject),
		}
	case reflect.Map:
		if t.Key().Kind() == reflect.String {
			if t.Elem().Kind() == reflect.Interface {
				return map[string]any{"type": "object"}
			}
			return map[string]any{
				"type":                 "object",
				"additionalProperties": SchemaFromType(t.Elem(), strictObject),
			}
		}
		return map[string]any{"type": "object"}
	case reflect.Struct:
		return structToSchema(t, strictObject)
	case reflect.Interface:
		return map[string]any{}
	default:
		return map[string]any{"type": "string"}
	}
}

type fieldMeta struct {
	name     string
	required bool
	schema   map[string]any
}

func collectStructFields(t reflect.Type, strictObject bool) []fieldMeta {
	var out []fieldMeta
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		jsonTag := f.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}
		if f.Anonymous && jsonTag == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, collectStructFields(ft, strictObject)...)
				continue
			}
		}

		name := f.Name
		omitempty := false
		if jsonTag != "" {
			parts := strings.Split(jsonTag, ",")
			if parts[0] != "" {
				name = parts[0]
			}
			for _, opt := range parts[1:] {
				if opt == "omitempty" || opt == "omitzero" {
					omitempty = true
				}
			}
		}

		isPtrOrCollection := f.Type.Kind() == reflect.Pointer ||
			f.Type.Kind() == reflect.Slice ||
			f.Type.Kind() == reflect.Map ||
			f.Type.Kind() == reflect.Interface

		required := !omitempty && !isPtrOrCollection
		if reqTag := f.Tag.Get("required"); reqTag != "" {
			required = strings.EqualFold(reqTag, "true")
		}

		propSchema := SchemaFromType(f.Type, strictObject)
		if desc := f.Tag.Get("desc"); desc != "" {
			propSchema["description"] = desc
		}
		if title := f.Tag.Get("title"); title != "" {
			propSchema["title"] = title
		}
		if enumTag := f.Tag.Get("enum"); enumTag != "" {
			parts := strings.Split(enumTag, ",")
			enums := make([]string, 0, len(parts))
			for _, p := range parts {
				trimmed := strings.TrimSpace(p)
				if trimmed != "" {
					enums = append(enums, trimmed)
				}
			}
			if len(enums) > 0 {
				propSchema["enum"] = enums
			}
		}
		out = append(out, fieldMeta{
			name:     name,
			required: required,
			schema:   propSchema,
		})
	}
	return out
}

func structToSchema(t reflect.Type, strictObject bool) map[string]any {
	fields := collectStructFields(t, strictObject)
	props := make(map[string]any, len(fields))
	var required []string
	var order []string
	for _, fm := range fields {
		props[fm.name] = fm.schema
		order = append(order, fm.name)
		if fm.required {
			required = append(required, fm.name)
		}
	}
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	if strictObject {
		schema["additionalProperties"] = false
	}
	_ = order
	return schema
}

// PromptArgumentsFromType extracts standard MCP PromptArgument entries in struct field order.
func PromptArgumentsFromType(t reflect.Type) []map[string]any {
	if t == nil {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	fields := collectStructFields(t, true)
	if len(fields) == 0 {
		return nil
	}
	args := make([]map[string]any, 0, len(fields))
	for _, fm := range fields {
		arg := map[string]any{
			"name":     fm.name,
			"required": fm.required,
		}
		if desc, ok := fm.schema["description"].(string); ok && desc != "" {
			arg["description"] = desc
		}
		args = append(args, arg)
	}
	return args
}

// DecodeAndValidateArgs validates rawArgs strictly against schema (rejecting unknown keys,
// checking required keys, coercing stringy scalars per umcp rules, checking enums) and decodes into T.
func DecodeAndValidateArgs[T any](rawArgs map[string]any, schema map[string]any) (T, error) {
	var zero T
	if rawArgs == nil {
		rawArgs = map[string]any{}
	}
	coerced, err := validateAndCoerceObject(rawArgs, schema, "$")
	if err != nil {
		return zero, err
	}
	encoded, err := json.Marshal(coerced)
	if err != nil {
		return zero, fmt.Errorf("invalid arguments: %w", err)
	}
	var out T
	if len(encoded) > 0 && string(encoded) != "null" {
		if err := json.Unmarshal(encoded, &out); err != nil {
			return zero, fmt.Errorf("invalid parameter type: %w", err)
		}
	}
	return out, nil
}

func validateAndCoerceObject(raw map[string]any, schema map[string]any, path string) (map[string]any, error) {
	props, _ := schema["properties"].(map[string]any)
	disallowExtra := false
	if ap, ok := schema["additionalProperties"].(bool); ok && !ap {
		disallowExtra = true
	}

	if disallowExtra {
		var unknown []string
		for k := range raw {
			if _, ok := props[k]; !ok {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return nil, fmt.Errorf("Unrecognized parameter(s): %s", strings.Join(unknown, ", "))
		}
	}

	reqList := schemaStringList(schema["required"])
	for _, reqKey := range reqList {
		val, exists := raw[reqKey]
		if !exists || val == nil {
			if path == "$" {
				return nil, fmt.Errorf("Required parameter '%s' is missing", reqKey)
			}
			return nil, fmt.Errorf("Required parameter '%s.%s' is missing", path, reqKey)
		}
	}

	out := make(map[string]any, len(raw))
	for k, v := range raw {
		propSchema, hasProp := props[k].(map[string]any)
		if !hasProp {
			if addSchema, ok := schema["additionalProperties"].(map[string]any); ok {
				cv, err := validateAndCoerceValue(v, addSchema, k)
				if err != nil {
					return nil, err
				}
				out[k] = cv
			} else {
				out[k] = v
			}
			continue
		}
		if v == nil {
			out[k] = nil
			continue
		}
		fieldPath := k
		if path != "$" {
			fieldPath = path + "." + k
		}
		cv, err := validateAndCoerceValue(v, propSchema, fieldPath)
		if err != nil {
			return nil, err
		}
		out[k] = cv
	}
	return out, nil
}

func validateAndCoerceValue(val any, schema map[string]any, name string) (any, error) {
	expectedType, _ := schema["type"].(string)
	coerced := coerceScalar(val, expectedType)

	switch expectedType {
	case "string":
		s, ok := coerced.(string)
		if !ok {
			return nil, fmt.Errorf("Invalid parameter '%s': expected string", name)
		}
		enums := schemaStringList(schema["enum"])
		if len(enums) > 0 && !slices.Contains(enums, s) {
			return nil, fmt.Errorf("Invalid value %q for '%s': must be one of [%s]", s, name, strings.Join(enums, ", "))
		}
		return s, nil

	case "boolean":
		b, ok := coerced.(bool)
		if !ok {
			return nil, fmt.Errorf("Invalid parameter '%s': expected boolean", name)
		}
		return b, nil

	case "integer":
		switch n := coerced.(type) {
		case int:
			return n, nil
		case int64:
			return n, nil
		case float64:
			if math.Trunc(n) != n || math.IsInf(n, 0) || math.IsNaN(n) {
				return nil, fmt.Errorf("Invalid parameter '%s': expected integer", name)
			}
			return int64(n), nil
		case json.Number:
			i, err := n.Int64()
			if err != nil {
				return nil, fmt.Errorf("Invalid parameter '%s': expected integer", name)
			}
			return i, nil
		default:
			return nil, fmt.Errorf("Invalid parameter '%s': expected integer", name)
		}

	case "number":
		switch n := coerced.(type) {
		case float64:
			if math.IsInf(n, 0) || math.IsNaN(n) {
				return nil, fmt.Errorf("Invalid parameter '%s': expected finite number", name)
			}
			return n, nil
		case int:
			return float64(n), nil
		case int64:
			return float64(n), nil
		case json.Number:
			f, err := n.Float64()
			if err != nil {
				return nil, fmt.Errorf("Invalid parameter '%s': expected number", name)
			}
			return f, nil
		default:
			return nil, fmt.Errorf("Invalid parameter '%s': expected number", name)
		}

	case "array":
		arr, ok := coerced.([]any)
		if !ok {
			return nil, fmt.Errorf("Invalid parameter '%s': expected array", name)
		}
		itemSchema, hasItems := schema["items"].(map[string]any)
		if !hasItems || len(itemSchema) == 0 {
			return arr, nil
		}
		out := make([]any, len(arr))
		for i, elem := range arr {
			cv, err := validateAndCoerceValue(elem, itemSchema, fmt.Sprintf("%s[%d]", name, i))
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil

	case "object":
		obj, ok := coerced.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("Invalid parameter '%s': expected object", name)
		}
		if _, hasProps := schema["properties"]; hasProps {
			return validateAndCoerceObject(obj, schema, name)
		}
		if addSchema, hasAdd := schema["additionalProperties"].(map[string]any); hasAdd {
			out := make(map[string]any, len(obj))
			for k, elem := range obj {
				cv, err := validateAndCoerceValue(elem, addSchema, fmt.Sprintf("%s.%s", name, k))
				if err != nil {
					return nil, err
				}
				out[k] = cv
			}
			return out, nil
		}
		return obj, nil

	default:
		return coerced, nil
	}
}

// coerceScalar performs umcp-style unambiguous coercion for stringy MCP clients.
func coerceScalar(val any, expectedType string) any {
	s, ok := val.(string)
	if !ok {
		return val
	}
	trimmed := strings.TrimSpace(s)
	switch expectedType {
	case "integer":
		if i, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			return i
		}
	case "number":
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return f
		}
	case "boolean":
		switch strings.ToLower(trimmed) {
		case "true", "1", "yes":
			return true
		case "false", "0", "no":
			return false
		}
	}
	return val
}

func schemaStringList(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// InferToolAnnotations derives MCP readOnlyHint, destructiveHint, and openWorldHint from tool naming
// conventions, matching rcarmo/umcp's _infer_tool_annotations.
func InferToolAnnotations(toolName string) ToolAnnotations {
	readPrefixes := []string{
		"list_", "get_", "read_", "inspect_", "extract_",
		"query_", "search_", "check_", "audit_", "fetch_",
		"calculate_", "recommend_", "help_",
	}
	readSubstrings := []string{
		"_list", "_get", "_read", "_inspect", "_extract",
		"_query", "_search", "_check", "_audit", "_fetch",
		"_calculate", "_recommend", "_help", "_info",
	}
	readExact := map[string]bool{
		"help":                  true,
		"search":                true,
		"audit":                 true,
		"list_supported_formats": true,
	}
	destructivePrefixes := []string{
		"delete_", "clear_", "cleanup_", "restart_", "purge_", "remove_",
	}
	destructiveSubstrings := []string{
		"_delete", "_clear", "_cleanup", "_restart", "_purge", "_remove",
	}
	openWorldPrefixes := []string{
		"web_", "azure_",
	}

	isReadOnly := readExact[toolName]
	if !isReadOnly {
		for _, p := range readPrefixes {
			if strings.HasPrefix(toolName, p) {
				isReadOnly = true
				break
			}
		}
	}
	if !isReadOnly {
		for _, sub := range readSubstrings {
			if strings.Contains(toolName, sub) {
				isReadOnly = true
				break
			}
		}
	}
	// Note: "generate_" is pure compute (read-only) when standalone!
	if strings.HasPrefix(toolName, "generate_") || strings.Contains(toolName, "_generate_") || strings.HasSuffix(toolName, "_generate") {
		isReadOnly = true
	}

	isDestructive := false
	for _, p := range destructivePrefixes {
		if strings.HasPrefix(toolName, p) {
			isDestructive = true
			break
		}
	}
	if !isDestructive {
		for _, sub := range destructiveSubstrings {
			if strings.Contains(toolName, sub) {
				isDestructive = true
				break
			}
		}
	}

	isOpenWorld := false
	for _, p := range openWorldPrefixes {
		if strings.HasPrefix(toolName, p) {
			isOpenWorld = true
			break
		}
	}

	var ann ToolAnnotations
	if isDestructive {
		ann.ReadOnlyHint = BoolPtr(false)
		ann.DestructiveHint = BoolPtr(true)
	} else if isReadOnly {
		ann.ReadOnlyHint = BoolPtr(true)
		ann.DestructiveHint = BoolPtr(false)
	} else {
		ann.ReadOnlyHint = BoolPtr(false)
		ann.DestructiveHint = BoolPtr(false)
	}
	if isOpenWorld {
		ann.OpenWorldHint = BoolPtr(true)
	}
	return ann
}
