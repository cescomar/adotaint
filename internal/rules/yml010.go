package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

var yml010 = Rule{
	ID:        "YML010",
	Title:     "AI agent runs with pipeline credentials",
	Category:  "Security",
	Severity:  High,
	Standards: []string{"CICD-SEC-4", "CICD-SEC-6"},
	Rationale: "An AI coding agent follows instructions found in what it reads: the files, diff and commit messages of the change being built, branch names, pull request descriptions and comments. " +
		"Whoever writes that text can steer it (prompt injection), and command-line flags do not bound it: some agents read their permissions from settings files in the checked-out repository. " +
		"With the job's OAuth token or a service connection in reach, a steered agent can push code, approve or complete pull requests, read other repositories and feeds, or write the credential into its output.",
	Remediation: "Run the agent in a job without credentials: no $(System.AccessToken) in env:, no checkout with persistCredentials: true, no service connection task. " +
		"Have it write its result to a file or artifact, and let a later job that does not run the agent publish or apply it. " +
		"If the agent itself must write, limit the job authorization scope to the current project and give the build identity only the permissions it needs.",
	Test: testYML010,
}

// agentCommand is an agent CLI's command name (or npm package name, after its scope), any
// case, with an optional Windows suffix; group 1 is the name. Whether it is a command and how
// it runs is decided by agentRun.
var agentCommand = regexp.MustCompile(`(?i)\b(aider|claude(?:-code)?|codex|copilot|(?:cursor-)?agent|gemini(?:-cli)?|grok|opencode)(?:\.exe|\.cmd)?\b`)

// agentCLI is how an agent CLI runs without a terminal, from its documentation (December
// 2026): one of words (a flag, as --flag=value too, or a subcommand) on its command line, a
// prompt piped into it, or a quoted argument with a space (a positional prompt, headless
// without a TTY).
type agentCLI struct {
	name   string // the finding's key
	words  []string
	piped  bool
	quoted bool
}

var (
	cursorCLI = agentCLI{name: "cursor-agent", words: []string{"-p", "--print"}} // also installed as agent
	claudeCLI = agentCLI{name: "claude", words: []string{"-p", "--print"}}
	geminiCLI = agentCLI{name: "gemini", words: []string{"-p", "--prompt"}, piped: true, quoted: true}
	agentCLIs = map[string]agentCLI{
		"aider":        {name: "aider", words: []string{"-m", "--message", "--msg", "-f", "--message-file"}},
		"claude":       claudeCLI,
		"claude-code":  claudeCLI,
		"codex":        {name: "codex", words: []string{"exec", "e"}},
		"copilot":      {name: "copilot", words: []string{"-p", "--prompt"}, piped: true},
		"agent":        cursorCLI,
		"cursor-agent": cursorCLI,
		"gemini":       geminiCLI,
		"gemini-cli":   geminiCLI,
		"grok":         {name: "grok", words: []string{"-p", "--single"}},
		"opencode":     {name: "opencode", words: []string{"run"}},
	}
)

// agentRun reports whether the agentCommand match at text[start:end] starts the agent
// without a terminal: the name stands alone (not part of ssh-agent or claude.md), and its
// command line (up to an unquoted ; & | ) #, a backslash-newline continuing it) has a word
// that runs it, or it is piped into or quoted as the CLI allows. Flags are case-sensitive.
func agentRun(cli agentCLI, text string, start, end int) bool {
	if start > 0 && strings.IndexByte("-.", text[start-1]) >= 0 || end < len(text) && strings.IndexByte("-.", text[end]) >= 0 {
		return false
	}
	line := strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(text[end:])
	line, _, _ = strings.Cut(line, "\n")
	for _, w := range shellWords(line) {
		if cli.quoted && strings.ContainsAny(w, " \t") {
			return true
		}
		for _, f := range cli.words {
			if w == f || strings.HasPrefix(f, "--") && strings.HasPrefix(w, f+"=") {
				return true
			}
		}
	}
	before := strings.TrimRight(text[strings.LastIndexByte(text[:start], '\n')+1:start], " \t")
	return cli.piped && strings.HasSuffix(before, "|") && !strings.HasSuffix(before, "||")
}

// agentHit is one agent run found in a step's scripts.
type agentHit struct {
	name string
	sk   sink
	t    located
	ref  yamlx.Ref
}

func testYML010(run *model.Run, _ map[string]any) Output {
	token := sources{names: map[string]string{"system.accesstoken": "System.AccessToken"}}
	var out Output
	for _, ctx := range run.Contexts {
		persisted := map[*model.Job]string{}      // path of an earlier checkout that persists the token
		undecided := map[*model.Job][]model.Gap{} // persistCredentials values that cannot be read
		for _, step := range ctx.Steps {
			sinks, unknowns := stepSinks(step)
			out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, unknowns...)...)
			var hits []agentHit
			for _, sk := range sinks {
				if sk.argv || sk.kind != SinkInlineScript {
					continue
				}
				texts, u := sinkTexts(ctx, step, sk)
				out.Unknowns = append(out.Unknowns, gapsAt(sk.file, sk.node, u...)...)
				for _, t := range texts {
					text, _ := yamlx.Scalar(t.node)
					refs := t.file.Find(t.node, agentCommand)
					for i, m := range agentCommand.FindAllStringSubmatchIndex(text, -1) {
						cli := agentCLIs[strings.ToLower(text[m[2]:m[3]])]
						if agentRun(cli, text, m[0], m[1]) {
							hits = append(hits, agentHit{cli.name, sk, t, refs[i]})
						}
					}
				}
			}
			if len(hits) > 0 {
				creds, unknowns := credentials(ctx, step, token, persisted[step.Job])
				// Gaps only matter when nothing is known to be in reach: a finding already stands.
				if len(creds) == 0 {
					out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, unknowns...)...)
					out.Unknowns = append(out.Unknowns, undecided[step.Job]...)
				}
				for _, h := range hits {
					if len(creds) > 0 {
						out.Findings = append(out.Findings, yml010Finding(ctx.Entry, step, h, creds))
					}
				}
			}
			if !ChecksOut(step) || persisted[step.Job] != "" {
				continue
			}
			for _, e := range step.All("persistCredentials") {
				switch persist, unknown := PersistValue(e.Value); {
				case persist:
					persisted[step.Job] = step.Path
				case unknown != "":
					file, _ := step.At(e)
					undecided[step.Job] = append(undecided[step.Job], model.GapAt(file, e.Value, unknown))
				}
			}
		}
	}
	return out
}

// credentials lists what an agent started by the step can use: the job's token mapped
// into its environment (directly or through variables), the token left in the Git
// configuration by an earlier checkout of the job (persistedBy, "" when none), the sign-in
// of an Azure service connection task. unknowns: env: values that cannot be followed.
func credentials(ctx *model.Context, step *model.Step, token sources, persistedBy string) (creds, unknowns []string) {
	mapped := false
	mappings, dynamic := envMappings(ctx, step)
	if dynamic {
		unknowns = append(unknowns, "DynamicValue")
	}
	for _, mp := range mappings {
		entries, dynamic := yamlx.Entries(mp.node)
		if dynamic != nil {
			unknowns = append(unknowns, "DynamicValue")
		}
		for _, en := range entries {
			text, ok := yamlx.Scalar(en.Value)
			if !ok || strings.Contains(text, "${{") || strings.Contains(text, "$[") {
				unknowns = append(unknowns, "DynamicValue")
				continue
			}
			for _, m := range macroRef.FindAllStringSubmatch(text, -1) {
				source, _, depth, dyn, _ := trace(m[1], step.Scope, token, nil)
				switch {
				case source != "":
					mapped = true
				case depth > maxPropagation:
					unknowns = append(unknowns, "PropagationDepth")
				case dyn:
					unknowns = append(unknowns, "DynamicValue")
				}
			}
		}
	}
	if mapped {
		creds = append(creds, "the job's OAuth token mapped into its environment")
	}
	if persistedBy != "" {
		creds = append(creds, fmt.Sprintf("the job's OAuth token left in the Git configuration by step %s (persistCredentials: true)", persistedBy))
	}
	if name := taskName(step); step.Kind == "task" && (name == "azurecli" || name == "azurepowershell") {
		creds = append(creds, "the Azure sign-in of the task's service connection")
	}
	return creds, unknowns
}

func yml010Finding(entry string, step *model.Step, h agentHit, creds []string) Finding {
	f := Finding{
		EntryPoints:    []string{entry},
		Location:       Location{File: h.t.file.Path, Line: h.ref.Line, Column: h.ref.Column},
		SourceOffset:   h.ref.Offset,
		StructuralPath: h.t.path,
		Key:            h.sk.kind + ":" + h.name,
		Detail:         fmt.Sprintf("Step %s runs the AI agent %s non-interactively with %s.", step.Path, h.name, strings.Join(creds, " and ")),
	}
	if h.t.path != step.Path {
		f.Detail = fmt.Sprintf("A template parameter passed into step %s (%s) runs the AI agent %s non-interactively with %s.", step.Path, step.File.Path, h.name, strings.Join(creds, " and "))
	}
	c := step.Conditional
	if h.sk.cond != nil {
		c = &model.Conditional{File: step.File.Path, Line: h.sk.cond.Line}
	}
	if c != nil {
		f.Conditional = &Position{File: c.File, Line: c.Line}
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", c.File, c.Line)
	}
	return f
}
