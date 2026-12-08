package rules

var yml002 = Rule{
	ID:        "YML002",
	Title:     "Checkout persists credentials",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-6"},
	Rationale: "persistCredentials: true leaves the job's OAuth token in the Git configuration of the working copy after the fetch. " +
		"Every later step of the job can read it, including build tools and scripts that come from the repository being built.",
	Remediation: "Remove persistCredentials: true. If a later step must push or fetch, pass $(System.AccessToken) to that step only, through env:.",
}
