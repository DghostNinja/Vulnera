package apisec

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Parameter struct {
	Name     string   `json:"name"`
	In       string   `json:"in"`
	Required bool     `json:"required,omitempty"`
	Example  string   `json:"example,omitempty"`
	Default  string   `json:"default,omitempty"`
	Enum     []string `json:"enum,omitempty"`
	Type     string   `json:"type,omitempty"`
}

type SecurityRequirement struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes,omitempty"`
}

type Endpoint struct {
	Method          string                `json:"method"`
	Path            string                `json:"path"`
	OperationID     string                `json:"operation_id,omitempty"`
	Summary         string                `json:"summary,omitempty"`
	Parameters      []Parameter           `json:"parameters,omitempty"`
	HasSecurity     bool                  `json:"has_security"`
	Security        []SecurityRequirement `json:"security,omitempty"`
	RequestBodyJSON bool                  `json:"request_body_json,omitempty"`
}

type Spec struct {
	Title     string     `json:"title,omitempty"`
	Version   string     `json:"version,omitempty"`
	OpenAPI   string     `json:"openapi,omitempty"`
	Swagger   string     `json:"swagger,omitempty"`
	BaseURL   string     `json:"base_url,omitempty"`
	Endpoints []Endpoint `json:"endpoints"`
}

func asMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case map[any]any:
		out := map[string]any{}
		for k, val := range t {
			out[fmt.Sprint(k)] = val
		}
		return out
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := map[string]any{}
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = normalizeYAML(t[i])
		}
		return out
	}
	return v
}

// ParseSpec parses an OpenAPI 2 (Swagger) or OpenAPI 3 document in JSON or
// YAML form.
func ParseSpec(data []byte) (*Spec, error) {
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, fmt.Errorf("empty OpenAPI document")
	}
	var root map[string]any
	if strings.HasPrefix(trim, "{") {
		if err := json.Unmarshal([]byte(trim), &root); err != nil {
			return nil, fmt.Errorf("parse JSON OpenAPI: %w", err)
		}
	} else {
		var raw any
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("parse YAML OpenAPI: %w", err)
		}
		root = asMap(normalizeYAML(raw))
	}
	if root == nil {
		return nil, fmt.Errorf("OpenAPI root must be an object")
	}
	spec := &Spec{
		OpenAPI: asString(root["openapi"]),
		Swagger: asString(root["swagger"]),
		BaseURL: baseURLFromRoot(root),
	}
	if spec.OpenAPI == "" && spec.Swagger == "" {
		return nil, fmt.Errorf("document is not OpenAPI 2 or 3 (missing openapi/swagger version)")
	}
	if info := asMap(root["info"]); info != nil {
		spec.Title = asString(info["title"])
		spec.Version = asString(info["version"])
	}
	topSecurity, topSecPresent := root["security"]
	paths := asMap(root["paths"])
	if paths == nil {
		return spec, nil
	}
	pathKeys := make([]string, 0, len(paths))
	for k := range paths {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)
	methods := []string{"get", "post", "put", "patch", "delete", "options", "head", "trace"}
	components := asMap(root["components"])
	swaggerDefs := asMap(root["definitions"])
	for _, p := range pathKeys {
		item := asMap(paths[p])
		if item == nil {
			continue
		}
		pathParams := parseParams(asSlice(item["parameters"]))
		for _, m := range methods {
			opVal, ok := item[m]
			if !ok {
				continue
			}
			op := asMap(opVal)
			if op == nil {
				continue
			}
			ep := Endpoint{
				Method:      strings.ToUpper(m),
				Path:        p,
				OperationID: asString(op["operationId"]),
				Summary:     asString(op["summary"]),
			}
			opParams := parseParams(asSlice(op["parameters"]))
			ep.Parameters = mergeParams(pathParams, opParams)
			// Swagger 2 body parameter schemas become body fields.
			for _, list := range [][]any{asSlice(item["parameters"]), asSlice(op["parameters"])} {
				for _, pv := range list {
					pm := asMap(pv)
					if pm == nil || asString(pm["in"]) != "body" {
						continue
					}
					fields := fieldsFromSchema(asMap(pm["schema"]), components, swaggerDefs)
					if len(fields) > 0 {
						ep.Parameters = mergeParams(ep.Parameters, fields)
						ep.RequestBodyJSON = true
					}
				}
			}
			// Request body fields (OpenAPI 3 and Swagger 2).
			if rb := asMap(op["requestBody"]); rb != nil {
				content := asMap(rb["content"])
				if content != nil {
					for media, mt := range content {
						if !strings.Contains(strings.ToLower(media), "json") {
							continue
						}
						ep.RequestBodyJSON = true
						schema := asMap(asMap(mt)["schema"])
						for _, param := range fieldsFromSchema(schema, components, swaggerDefs) {
							ep.Parameters = mergeParams(ep.Parameters, []Parameter{param})
						}
						break
					}
				}
			}
			for _, pnum := range ep.Parameters {
				if pnum.In == "body" {
					ep.RequestBodyJSON = true
				}
			}
			// Security: operation override (including empty list) else top-level.
			if secVal, present := op["security"]; present {
				ep.Security = parseSecurity(asSlice(secVal))
				ep.HasSecurity = len(ep.Security) > 0
			} else if topSecPresent {
				ep.Security = parseSecurity(asSlice(topSecurity))
				ep.HasSecurity = len(ep.Security) > 0
			}
			spec.Endpoints = append(spec.Endpoints, ep)
		}
	}
	return spec, nil
}

func baseURLFromRoot(root map[string]any) string {
	if servers := asSlice(root["servers"]); len(servers) > 0 {
		if s := asMap(servers[0]); s != nil {
			if u := asString(s["url"]); u != "" {
				return strings.TrimRight(u, "/")
			}
		}
	}
	host := asString(root["host"])
	basePath := asString(root["basePath"])
	scheme := "https"
	if schemes := asSlice(root["schemes"]); len(schemes) > 0 {
		if s := asString(schemes[0]); s != "" {
			scheme = s
		}
	}
	if host != "" {
		return strings.TrimRight(scheme+"://"+host+basePath, "/")
	}
	if basePath != "" {
		return strings.TrimRight(basePath, "/")
	}
	return ""
}

func parseParams(list []any) []Parameter {
	var out []Parameter
	for _, pv := range list {
		m := asMap(pv)
		if m == nil {
			continue
		}
		if ref := asString(m["$ref"]); ref != "" {
			// Unresolved parameter references are kept by name if possible.
			continue
		}
		p := Parameter{
			Name: asString(m["name"]), In: asString(m["in"]),
			Required: func() bool { b, _ := m["required"].(bool); return b }(),
			Example:  asString(m["example"]),
		}
		if p.Example == "" {
			for k, v := range m {
				if strings.HasPrefix(strings.ToLower(k), "x-example") {
					p.Example = asString(v)
					break
				}
			}
		}
		if schema := asMap(m["schema"]); schema != nil {
			if p.Type == "" {
				p.Type = asString(schema["type"])
			}
			if p.Default == "" {
				p.Default = asString(schema["default"])
			}
			if p.Example == "" {
				p.Example = asString(schema["example"])
			}
			p.Enum = enumValues(schema["enum"])
		}
		if p.Type == "" {
			p.Type = asString(m["type"])
		}
		if p.Default == "" {
			p.Default = asString(m["default"])
		}
		if len(p.Enum) == 0 {
			p.Enum = enumValues(m["enum"])
		}
		if p.In == "body" {
			// Swagger 2 body parameter; fields are parsed from schema.
			continue
		}
		if p.Name != "" && p.In != "" {
			out = append(out, p)
		}
	}
	return out
}

func enumValues(v any) []string {
	var out []string
	for _, item := range asSlice(v) {
		if s := asString(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func fieldsFromSchema(schema map[string]any, components, defs map[string]any) []Parameter {
	if schema == nil {
		return nil
	}
	if ref := asString(schema["$ref"]); ref != "" {
		schema = resolveRef(ref, components, defs)
		if schema == nil {
			return nil
		}
	}
	if props := asMap(schema["properties"]); props != nil {
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []Parameter
		for _, k := range keys {
			pm := asMap(props[k])
			p := Parameter{Name: k, In: "body"}
			if pm != nil {
				if ref := asString(pm["$ref"]); ref != "" {
					if resolved := resolveRef(ref, components, defs); resolved != nil {
						pm = resolved
					}
				}
				p.Type = asString(pm["type"])
				p.Example = asString(pm["example"])
				p.Default = asString(pm["default"])
				p.Enum = enumValues(pm["enum"])
			}
			out = append(out, p)
		}
		return out
	}
	return nil
}

func resolveRef(ref string, components, defs map[string]any) map[string]any {
	if strings.HasPrefix(ref, "#/components/schemas/") && components != nil {
		schemas := asMap(components["schemas"])
		return asMap(schemas[strings.TrimPrefix(ref, "#/components/schemas/")])
	}
	if strings.HasPrefix(ref, "#/definitions/") && defs != nil {
		return asMap(defs[strings.TrimPrefix(ref, "#/definitions/")])
	}
	return nil
}

func mergeParams(base, override []Parameter) []Parameter {
	idx := map[string]int{}
	var out []Parameter
	add := func(p Parameter) {
		key := p.In + "|" + p.Name
		if i, ok := idx[key]; ok {
			out[i] = p
			return
		}
		idx[key] = len(out)
		out = append(out, p)
	}
	for _, p := range base {
		add(p)
	}
	for _, p := range override {
		add(p)
	}
	return out
}

func parseSecurity(list []any) []SecurityRequirement {
	var out []SecurityRequirement
	for _, item := range list {
		m := asMap(item)
		if m == nil {
			continue
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			var scopes []string
			for _, s := range asSlice(m[k]) {
				if str := asString(s); str != "" {
					scopes = append(scopes, str)
				}
			}
			out = append(out, SecurityRequirement{Name: k, Scopes: scopes})
		}
	}
	return out
}

func ParseSpecFile(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSpec(data)
}
