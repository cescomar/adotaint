package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The published schema is checked against real reports: every golden case and the baseline
// and suppression runs validate against docs/schema/report.schema.json. The validator supports
// the keywords the schema uses: type, enum, properties, required, additionalProperties: false,
// items, $ref (local), anyOf, pattern.

var loadSchema = sync.OnceValues(func() (map[string]any, error) {
	data, err := os.ReadFile("../../docs/schema/report.schema.json")
	if err != nil {
		return nil, err
	}
	var s map[string]any
	return s, json.Unmarshal(data, &s)
})

func validateReport(t *testing.T, data []byte) {
	t.Helper()
	schema, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if err := validate(schema, schema, v, "$"); err != nil {
		t.Errorf("report does not match docs/schema/report.schema.json: %v", err)
	}
}

func validate(root, s map[string]any, v any, at string) error {
	if ref, ok := s["$ref"].(string); ok {
		def := root
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			def = def[part].(map[string]any)
		}
		return validate(root, def, v, at)
	}
	if anyOf, ok := s["anyOf"].([]any); ok {
		for _, alt := range anyOf {
			if validate(root, alt.(map[string]any), v, at) == nil {
				return nil
			}
		}
		return fmt.Errorf("%s: matches no alternative", at)
	}
	if enum, ok := s["enum"].([]any); ok && !slices.Contains(enum, v) {
		return fmt.Errorf("%s: %v not in %v", at, v, enum)
	}
	if typ, ok := s["type"]; ok {
		types, _ := typ.([]any)
		if name, ok := typ.(string); ok {
			types = []any{name}
		}
		if got := any(jsonType(v)); !slices.Contains(types, got) && !(got == "integer" && slices.Contains(types, any("number"))) {
			return fmt.Errorf("%s: %s, want %v", at, jsonType(v), types)
		}
	}
	switch v := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		required, _ := s["required"].([]any)
		for _, r := range required {
			if _, ok := v[r.(string)]; !ok {
				return fmt.Errorf("%s: missing %s", at, r)
			}
		}
		for k, val := range v {
			p, ok := props[k].(map[string]any)
			if !ok {
				if s["additionalProperties"] == false {
					return fmt.Errorf("%s: unexpected %s", at, k)
				}
				continue
			}
			if err := validate(root, p, val, at+"."+k); err != nil {
				return err
			}
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, item := range v {
				if err := validate(root, items, item, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	case string:
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(v) {
			return fmt.Errorf("%s: %q does not match %s", at, v, p)
		}
	}
	return nil
}

func jsonType(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if v == float64(int64(v)) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

func TestSchemaRejectsWhatItShould(t *testing.T) {
	schema, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"missing field": `{"tool":"adotaint"}`,
		"unknown field": `{"tool":"adotaint","schemaVersion":1,"version":"v","generatedAt":"x","scope":{"root":"r","repository":{"provider":null,"projectId":null,"repositoryId":null,"revision":null},"entryPointSource":"Explicit"},"entryPoints":[],"rules":[],"findings":[],"suppressions":[],"baseline":null,"extra":1}`,
	} {
		var v any
		_ = json.Unmarshal([]byte(doc), &v)
		if validate(schema, schema, v, "$") == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
