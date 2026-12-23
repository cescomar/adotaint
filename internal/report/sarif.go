package report

import (
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/rules"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	ColumnKind  string            `json:"columnKind"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifRuleLevel `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifRuleLevel struct {
	Enabled bool   `json:"enabled"`
	Level   string `json:"level"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications"`
}

type sarifNotification struct {
	Level          string          `json:"level"`
	Message        sarifText       `json:"message"`
	AssociatedRule *sarifReference `json:"associatedRule,omitempty"`
}

type sarifReference struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	RelatedLocations    []sarifLocation    `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Properties          map[string]string  `json:"properties"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	BaselineState       string             `json:"baselineState,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// WriteSARIF writes the report as SARIF 2.1.0 (SPEC §10.5) for GitHub code scanning and
// GitHub Advanced Security for Azure DevOps. Messages are the report's own texts (typed
// facts, reason codes and paths); the same '##' escape as the JSON report applies.
func WriteSARIF(w io.Writer, r Report) error {
	driver := sarifDriver{Name: "adotaint", InformationURI: "https://github.com/cescomar/adotaint", SemanticVersion: strings.TrimPrefix(r.Version, "v")}
	if driver.SemanticVersion == "dev" {
		driver.SemanticVersion = ""
	}
	index := map[string]int{}
	inv := sarifInvocation{ExecutionSuccessful: true, Notifications: []sarifNotification{}}
	norm := normalized(r)
	// A descriptor can advertise a score only if it applies to every result. Keep rule
	// identities stable when argv and shell findings of the same rule have different scores.
	shared := map[string]rules.Severity{}
	for _, f := range norm.Findings {
		if prev, ok := shared[f.RuleID]; ok && prev != f.Severity {
			shared[f.RuleID] = 0
		} else {
			shared[f.RuleID] = f.Severity
		}
	}
	for _, entry := range norm.Rules {
		meta, ok := rules.Lookup(entry.ID)
		if !ok {
			return fmt.Errorf("rule %s is not in the catalog", entry.ID)
		}
		index[entry.ID] = len(driver.Rules)
		severity, ok := shared[entry.ID]
		if !ok {
			severity = entry.Severity
		}
		defaultLevel := level(entry.Severity)
		if severity != 0 {
			defaultLevel = level(severity)
		}
		driver.Rules = append(driver.Rules, sarifRule{
			ID:                   meta.ID,
			Name:                 pascal(meta.Title),
			ShortDescription:     sarifText{meta.Title},
			FullDescription:      sarifText{meta.Rationale},
			Help:                 sarifText{meta.Remediation},
			DefaultConfiguration: sarifRuleLevel{Enabled: entry.Status != engine.StatusDisabled, Level: defaultLevel},
			Properties:           sarifRuleProps{Tags: append([]string{"security", "azure-pipelines"}, meta.Standards...), SecuritySeverity: score(severity)},
		})
		switch entry.Status {
		case engine.StatusEvaluated, engine.StatusDisabled:
		case engine.StatusError:
			inv.ExecutionSuccessful = false
			inv.Notifications = append(inv.Notifications, sarifNotification{Level: "error", Message: sarifText{entry.Message}, AssociatedRule: &sarifReference{entry.ID}})
		default:
			inv.Notifications = append(inv.Notifications, sarifNotification{Level: "warning", Message: sarifText{entry.Message}, AssociatedRule: &sarifReference{entry.ID}})
		}
	}
	for _, ep := range norm.EntryPoints {
		if ep.Status != engine.CoverageEvaluated {
			msg := fmt.Sprintf("Entry point %s is %s: %s.", ep.Path, ep.Status, strings.Join(ep.Reasons, ", "))
			inv.Notifications = append(inv.Notifications, sarifNotification{Level: "warning", Message: sarifText{msg}})
		}
	}
	run := sarifRun{Tool: sarifTool{driver}, Invocations: []sarifInvocation{inv}, ColumnKind: "utf16CodeUnits", Results: []sarifResult{}}
	place := func(l rules.Location) sarifLocation {
		return sarifLocation{sarifPhysical{
			ArtifactLocation: artifact(l.File, norm.Scope.Repositories),
			Region:           sarifRegion{StartLine: l.Line, StartColumn: l.Column},
		}}
	}
	for _, f := range norm.Findings {
		res := sarifResult{
			RuleID: f.RuleID, RuleIndex: index[f.RuleID], Level: level(f.Severity), Message: sarifText{message(f)},
			Locations:           []sarifLocation{place(f.Location)},
			PartialFingerprints: map[string]string{"adotaint/v1": f.Fingerprint},
			Properties:          map[string]string{"security-severity": score(f.Severity)},
		}
		for _, l := range f.RelatedLocations {
			res.RelatedLocations = append(res.RelatedLocations, place(l))
		}
		if f.Suppressed && f.SuppressionReason != nil {
			res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: *f.SuppressionReason}}
		}
		if r.Baseline != nil {
			res.BaselineState = "new"
			if f.InBaseline {
				res.BaselineState = "unchanged"
			}
		}
		run.Results = append(run.Results, res)
	}
	return encode(w, sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}})
}

// level maps a severity to a SARIF level, as adoscope does.
func level(s rules.Severity) string {
	switch {
	case s >= rules.High:
		return "error"
	case s == rules.Medium:
		return "warning"
	}
	return "note"
}

// score is the GitHub security-severity of a severity, as adoscope does.
func score(s rules.Severity) string {
	return map[rules.Severity]string{rules.Critical: "9.5", rules.High: "8.0", rules.Medium: "5.5", rules.Low: "3.0", rules.Info: "1.0"}[s]
}

// artifact locates a file: `alias:path` of a checkout mapped with --repository is relative to
// a base named after the alias (a path of the scanned repository never contains ':'),
// everything else to %SRCROOT%.
// ponytail: code scanning UIs show only the scanned repository's files; results located in a
// mapped repository may appear without a link.
func artifact(file string, aliases []string) sarifArtifact {
	if alias, rel, ok := strings.Cut(file, ":"); ok && slices.Contains(aliases, alias) {
		return sarifArtifact{URI: fileURI(rel), URIBaseID: alias}
	}
	return sarifArtifact{URI: fileURI(file), URIBaseID: "%SRCROOT%"}
}

// fileURI escapes each segment of a repository-relative path.
func fileURI(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return strings.Join(segments, "/")
}

func pascal(title string) string {
	var b strings.Builder
	for _, word := range strings.FieldsFunc(title, func(r rune) bool { return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9') }) {
		b.WriteString(strings.ToUpper(word[:1]) + word[1:])
	}
	return b.String()
}
