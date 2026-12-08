package report

import (
	"testing"

	"go.yaml.in/yaml/v3"
)

// Only names reach the facts file (SPEC §2.3, §9): text that could carry more than a name, or
// break a log line, is refused.
func TestNameOf(t *testing.T) {
	str := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	for _, n := range []*yaml.Node{
		str("Team\u2028Second line"), str("a\u202eb"), str("line\nbreak"), str("$(secret)"), str(""),
		{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, {Kind: yaml.MappingNode},
	} {
		if name, ok := nameOf(n); ok {
			t.Errorf("%q accepted as %q", n.Value, name)
		}
	}
	if name, ok := nameOf(str("  linux-selfhosted pool  ")); !ok || name != "linux-selfhosted pool" {
		t.Errorf("a plain name was refused: %q %v", name, ok)
	}
}
