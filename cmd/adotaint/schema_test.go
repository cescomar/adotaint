package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The published schemas are checked against real output: every golden case validates its
// report against docs/schema/report.schema.json and its facts against facts.schema.json. The
// validator supports the keywords the schemas use: type, enum, properties, required,
// additionalProperties: false, items, $ref (local), anyOf, dependentSchemas, pattern.

var (
	schemaMu sync.Mutex
	schemas  = map[string]map[string]any{}
)

func loadSchema(name string) (map[string]any, error) {
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if s, ok := schemas[name]; ok {
		return s, nil
	}
	data, err := os.ReadFile("../../docs/schema/" + name + ".schema.json")
	if err != nil {
		return nil, err
	}
	var s map[string]any
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	schemas[name] = s
	return s, nil
}

func validateReport(t *testing.T, data []byte) { t.Helper(); validateAgainst(t, "report", data) }

func validateAgainst(t *testing.T, name string, data []byte) {
	t.Helper()
	schema, err := loadSchema(name)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if err := validate(schema, schema, v, "$"); err != nil {
		t.Errorf("output does not match docs/schema/%s.schema.json: %v", name, err)
	}
}

// compareFacts compares the facts of a golden case with its facts.json, when the case has
// one; version and generatedAt are not compared.
func compareFacts(t *testing.T, wantPath string, got []byte) {
	t.Helper()
	want, err := os.ReadFile(wantPath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var w, g map[string]any
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: %v", wantPath, err)
	}
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	for _, m := range []map[string]any{w, g} {
		delete(m, "version")
		delete(m, "generatedAt")
	}
	if !reflect.DeepEqual(w, g) {
		pretty, _ := json.MarshalIndent(g, "", "  ")
		t.Errorf("facts differ from %s; got:\n%s", wantPath, pretty)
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
				anyOf = nil
				break
			}
		}
		if anyOf != nil {
			return fmt.Errorf("%s: matches no alternative", at)
		}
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
		deps, _ := s["dependentSchemas"].(map[string]any)
		for k, sub := range deps {
			if _, present := v[k]; present {
				if err := validate(root, sub.(map[string]any), v, at); err != nil {
					return err
				}
			}
		}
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
	const pipeline = `{"entryPoint":"a.yml","coverage":{"status":"Evaluated","reasons":[]},"triggers":{"ci":"Default","pr":"Default","schedules":"Absent"},"pools":[],"environments":[],"persistCredentials":false,"variablesInSinks":[],"untrustedSinkFindings":0,"repositories":[]`
	const facts = `{"tool":"adotaint","kind":"PipelineFacts","schemaVersion":1,"version":"v","generatedAt":"x","repository":{"provider":null,"projectId":null,"repositoryId":null,"revision":null},"entryPointSource":"Explicit","pipelines":[`
	for _, tc := range []struct{ schema, name, doc string }{
		{"report", "missing field", `{"tool":"adotaint"}`},
		{"report", "unknown field", `{"tool":"adotaint","schemaVersion":1,"version":"v","generatedAt":"x","scope":{"root":"r","repositories":[],"repository":{"provider":null,"projectId":null,"repositoryId":null,"revision":null},"entryPointSource":"Explicit"},"entryPoints":[],"rules":[],"findings":[],"suppressions":[],"baseline":null,"extra":1}`},
		{"facts", "valid control", ""},
		{"facts", "unknown pool kind", facts + pipeline[:len(pipeline)-len(`"pools":[],"environments":[],"persistCredentials":false,"variablesInSinks":[],"untrustedSinkFindings":0,"repositories":[]`)] + `"pools":[{"kind":"Shared","name":null,"file":"a.yml","line":1}],"environments":[],"persistCredentials":false,"variablesInSinks":[],"untrustedSinkFindings":0,"repositories":[]}]}`},
		{"facts", "missing persistCredentials", facts + strings.Replace(pipeline, `"persistCredentials":false,`, "", 1) + `}]}`},
	} {
		schema, err := loadSchema(tc.schema)
		if err != nil {
			t.Fatal(err)
		}
		doc := tc.doc
		if tc.name == "valid control" {
			doc = facts + pipeline + `}]}`
		}
		var v any
		if err := json.Unmarshal([]byte(doc), &v); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := validate(schema, schema, v, "$"); (err == nil) != (tc.name == "valid control") {
			t.Errorf("%s/%s: validation result %v", tc.schema, tc.name, err)
		}
	}
}
