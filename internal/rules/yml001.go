package rules

import (
	"fmt"
	"regexp"
	"strings"
)

// macroName is what the agent accepts between $( and ): letters, digits, '.', '_' (SPEC §7.3).
var macroName = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)

var yml001 = Rule{
	ID:        "YML001",
	Title:     "Untrusted predefined variable expanded into a script",
	Category:  "Security",
	Severity:  High,
	Standards: []string{"CICD-SEC-4"},
	Rationale: "The agent replaces $(Variable) macros in the text of a script or of shell-parsed arguments before the interpreter runs, so quoting in the script does not help. " +
		"Values such as branch names, commit messages and author names are chosen by whoever pushes or opens a pull request: " +
		"Git allows characters like $ ( ) ; & | ` in branch names, enough to run commands inside the pipeline with its identity and secrets.",
	Remediation: "Do not expand the value into the script text. Non-secret predefined variables are already in the environment (Build.SourceBranchName as BUILD_SOURCEBRANCHNAME): " +
		"read them as data, quoted (\"$BUILD_SOURCEBRANCHNAME\" in bash, $env:BUILD_SOURCEBRANCHNAME in PowerShell), or map them explicitly with env:. " +
		"Never pass them to eval, Invoke-Expression or a shell -c.",
	Parameters: map[string]any{
		// Canonical spelling: keys of findings use it whatever the case in the pipeline.
		"untrustedVariables": []string{
			"Build.RequestedFor",
			"Build.SourceBranch",
			"Build.SourceBranchName",
			"Build.SourceVersionAuthor",
			"Build.SourceVersionMessage",
			"System.PullRequest.SourceBranch",
			"System.PullRequest.SourceRepositoryUri",
		},
	},
	Validate: func(params map[string]any) []string {
		var problems []string
		names := params["untrustedVariables"].([]string)
		if len(names) == 0 {
			// An empty list would make YML001 find nothing and read as clean: disable it instead.
			problems = append(problems, "untrustedVariables: list at least one variable, or disable YML001")
		}
		seen := map[string]bool{}
		for _, name := range names {
			if !macroName.MatchString(name) {
				problems = append(problems, fmt.Sprintf("untrustedVariables: %q is not a variable name (letters, digits, '.', '_')", name))
			}
			if seen[strings.ToLower(name)] {
				problems = append(problems, fmt.Sprintf("untrustedVariables: %q is listed twice (names are case-insensitive)", name))
			}
			seen[strings.ToLower(name)] = true
		}
		return problems
	},
}
