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
// prompt on stdin, or a quoted argument with a space (a positional prompt, headless
// without a TTY).
type agentCLI struct {
	name   string // the finding's key
	words  []string
	stdin  bool
	quoted bool
}

var (
	cursorCLI = agentCLI{name: "cursor-agent", words: []string{"-p", "--print"}} // also installed as agent
	claudeCLI = agentCLI{name: "claude", words: []string{"-p", "--print"}}
	geminiCLI = agentCLI{name: "gemini", words: []string{"-p", "--prompt"}, stdin: true, quoted: true}
	agentCLIs = map[string]agentCLI{
		"aider":        {name: "aider", words: []string{"-m", "--message", "--msg", "-f", "--message-file"}},
		"claude":       claudeCLI,
		"claude-code":  claudeCLI,
		"codex":        {name: "codex", words: []string{"exec", "e"}},
		"copilot":      {name: "copilot", words: []string{"-p", "--prompt"}, stdin: true},
		"agent":        cursorCLI,
		"cursor-agent": cursorCLI,
		"gemini":       geminiCLI,
		"gemini-cli":   geminiCLI,
		"grok":         {name: "grok", words: []string{"-p", "--single"}},
		"opencode":     {name: "opencode", words: []string{"run"}},
	}
)

// Join explicit continuations once per script, keeping the byte offsets of agentCommand.
var agentContinuations = [...]*strings.Replacer{
	shellUnknown:    strings.NewReplacer("\\\r\n", "   ", "\\\n", "  ", "^\r\n", "   ", "^\n", "  ", "\r\n", " \n"),
	shellBash:       strings.NewReplacer("\\\r\n", "   ", "\\\n", "  ", "\r\n", " \n"),
	shellPowerShell: strings.NewReplacer("`\r\n", "   ", "`\n", "  ", "\r\n", " \n"),
}

const (
	launcherOptions = `[ \t]+(?:-[^\s;&|]*[ \t]+)*`
	// packageLauncher runs a command straight from a package: npx, bunx, pnpm dlx, yarn dlx.
	packageLauncher = `npx|bunx|(?:pnpm|yarn)` + launcherOptions + `dlx`
)

var (
	agentPrefix = regexp.MustCompile(`(?i)^(?:\$[a-z_]\w*[ \t]*=[ \t]*|` +
		`(?:if|then|else|elif|do|while|until|!|sudo|timeout)[ \t]+|` +
		`(?:[a-z_]\w*=(?:"[^"]*"|'[^']*'|\S*)|env|exec|time|nohup|command|` + packageLauncher + `)` + launcherOptions + `)`)
	sudoOperand    = regexp.MustCompile(`^(?:-[ugCDhpRrTU]|--(?:user|group|host|prompt|role|type|chdir|chroot|close-from|command-timeout))[ \t]+`)
	timeoutOperand = regexp.MustCompile(`^(?:-[ks]|--kill-after|--signal)[ \t]+`)
	launcherWord   = regexp.MustCompile(`^(?:"[^"]*"|'[^']*'|\S+)[ \t]+`)
	timeoutLength  = regexp.MustCompile(`(?i)^\d+(?:\.\d+)?[smhd]?[ \t]+`)
	// A single pipe can itself continue the line, including before a package launcher.
	agentPipe = regexp.MustCompile(`(?i)(?:^|[^|])\|[ \t]*(?:\n[ \t]*)?` +
		`(?:(?:` + packageLauncher + `)` + launcherOptions + `)?(?:@[^\s/]+/)?$`)
	// Greedily skip to the last stdin redirect, keeping quoted "<x>" and other fds out.
	agentInput = regexp.MustCompile(`^(?:'[^']*'|"(?:[^"\\]|\\.)*"|\\.|[^'"\\;&|)#])*(?:^|[ \t])0?<`)
)

// agentPosition accepts only launchers (package launchers included) and a possible path
// before the command. Consume mandatory operands before looking for another launcher:
// in sudo -u agent, agent is the user, not the command.
func agentPosition(before string) bool {
	rest := strings.TrimLeft(before[strings.LastIndexAny(before, ";&|({`")+1:], " \t")
	for rest != "" {
		prefix := agentPrefix.FindString(rest)
		if prefix == "" {
			// The command word can be quoted; the path rule applies to it unquoted.
			word := strings.TrimLeft(rest, `"'`)
			return !strings.ContainsAny(word, " \t") &&
				(word == "" || strings.HasSuffix(word, "/") || strings.HasSuffix(word, `\`))
		}
		rest = rest[len(prefix):]
		var operand *regexp.Regexp
		switch strings.ToLower(strings.TrimRight(prefix, " \t")) {
		case "sudo":
			operand = sudoOperand
		case "timeout":
			operand = timeoutOperand
		default:
			continue
		}
		for strings.HasPrefix(rest, "-") {
			rest = rest[len(operand.FindString(rest)):]
			word := launcherWord.FindString(rest)
			if word == "" {
				return false
			}
			rest = rest[len(word):]
		}
		if operand == timeoutOperand {
			duration := timeoutLength.FindString(rest)
			if duration == "" {
				return false
			}
			rest = rest[len(duration):]
		}
	}
	return true
}

// wordEnds reports whether a word ends before text: nothing follows it on the command line,
// or a character that cannot continue the word.
func wordEnds(text string) bool {
	return text == "" || strings.IndexByte(" \t\r\n;&|()#<>", text[0]) >= 0
}

// quoteAt returns the quote character still open at the end of text, or 0.
func quoteAt(text string) byte {
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case quote == '"' && c == '\\' && i+1 < len(text):
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '\\' && i+1 < len(text):
			i++
		}
	}
	return quote
}

// A redirect overrides a pipe. Only a literal /dev/null target supplies no prompt.
func agentStdin(before, line string) bool {
	if redirect := agentInput.FindString(line); redirect != "" {
		target := strings.TrimLeft(line[len(redirect):], " \t")
		tail, null := strings.CutPrefix(target, "/dev/null")
		return !null || tail != "" && strings.IndexByte(" \t;|&#)<>", tail[0]) < 0
	}
	from := strings.LastIndexByte(before, '\n') + 1
	if from > 0 {
		from = strings.LastIndexByte(before[:from-1], '\n') + 1
	}
	return agentPipe.MatchString(before[from:])
}

// Gemini options taking a value, not a positional prompt:
// https://geminicli.com/docs/cli/cli-reference/#cli-options
// https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md
// https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/config.ts
func geminiValueFlag(word string) bool {
	switch word {
	case "--model", "-m", "--prompt", "-p", "--prompt-interactive", "-i", "--worktree", "-w",
		"--approval-mode", "--allowed-mcp-server-names", "--allowed-tools", "--extensions", "-e",
		"--resume", "-r", "--delete-session", "--include-directories", "--output-format", "-o",
		"--policy", "--admin-policy", "--session-file", "--session-id",
		"--fake-responses", "--fake-responses-non-strict", "--record-responses":
		return true
	}
	return false
}

// agentRun returns the canonical name of a headless run at text[start:end], or "".
// The name must stand alone (not ssh-agent or claude.md); the generic alias agent and
// Gemini's positional prompt need command position, so that prose in a quoted argument
// (… via Gemini CLI. Build: …) is not a run. After joining escaped lines, Copilot and
// Gemini accept stdin from an unquoted redirect or a pipe, including a pipe on the previous
// line or through a package launcher. Gemini also accepts a quoted prompt with spaces,
// not an option's value. Quotes are removed only around the command word itself: the quote
// opens it, in command position, and closes at its end, so a quoted argument is not a
// command.
// Flags and subcommands are case-sensitive.
func agentRun(name, text string, start, end int) string {
	if start > 0 && strings.IndexByte("-.", text[start-1]) >= 0 || end < len(text) && strings.IndexByte(`-./\`, text[end]) >= 0 {
		return ""
	}
	before := text[strings.LastIndexByte(text[:start], '\n')+1 : start]
	command := agentPosition(before)
	if name == "agent" && !command {
		return ""
	}
	cli := agentCLIs[name]
	rest := text[end:]
	if q := quoteAt(before); q != 0 && command && strings.HasPrefix(rest, string(q)) && wordEnds(rest[1:]) {
		rest = rest[1:] // the closing quote of the quoted command word
	}
	line, _, _ := strings.Cut(rest, "\n")
	if cli.stdin && agentStdin(text[:start], line) {
		return cli.name
	}
	words := shellWords(line)
	for i, w := range words {
		if cli.quoted && command && strings.ContainsAny(w, " \t") && !(strings.HasPrefix(w, "--") && strings.Contains(w, "=")) &&
			(i == 0 || !geminiValueFlag(words[i-1])) {
			return cli.name
		}
		for _, f := range cli.words {
			if w == f || strings.HasPrefix(f, "--") && strings.HasPrefix(w, f+"=") {
				return cli.name
			}
		}
	}
	return ""
}

// agentHit is one agent run found in a step's scripts.
type agentHit struct {
	name string
	sk   sink
	t    located
	ref  yamlx.Ref
}

// agentRuns returns every headless agent run in a step's scripts, and the reason codes of
// the sinks and bound texts that cannot be read. YML010 and YML011 share this detection.
func agentRuns(ctx *model.Context, step *model.Step) (hits []agentHit, gaps []model.Gap) {
	sinks, unknowns := stepSinks(step)
	gaps = gapsAt(step.File, step.Node, unknowns...)
	for _, sk := range sinks {
		if sk.argv || sk.kind != SinkInlineScript {
			continue
		}
		texts, u := sinkTexts(ctx, step, sk)
		gaps = append(gaps, gapsAt(sk.file, sk.node, u...)...)
		for _, t := range texts {
			text, _ := yamlx.Scalar(t.node)
			matches := agentCommand.FindAllStringSubmatchIndex(text, -1)
			if len(matches) == 0 {
				continue
			}
			refs := t.file.Find(t.node, agentCommand)
			text = agentContinuations[shellOf(step)].Replace(text)
			for i, m := range matches {
				name := strings.ToLower(text[m[2]:m[3]])
				if agent := agentRun(name, text, m[0], m[1]); agent != "" {
					hits = append(hits, agentHit{agent, sk, t, refs[i]})
				}
			}
		}
	}
	return hits, gaps
}

// persistsToken reads a checkout step's persistCredentials: the step's path when it leaves
// the job's OAuth token in the Git configuration for the steps after it, and the gaps of
// the values that cannot be read.
func persistsToken(step *model.Step) (path string, gaps []model.Gap) {
	if !ChecksOut(step) {
		return "", nil
	}
	for _, e := range step.All("persistCredentials") {
		switch persist, unknown := PersistValue(e.Value); {
		case persist:
			path = step.Path
		case unknown != "":
			file, _ := step.At(e)
			gaps = append(gaps, model.GapAt(file, e.Value, unknown))
		}
	}
	return path, gaps
}

func testYML010(run *model.Run, _ map[string]any) Output {
	token := sources{names: map[string]string{"system.accesstoken": "System.AccessToken"}}
	var out Output
	for _, ctx := range run.Contexts {
		persisted := map[*model.Job]string{}      // path of an earlier checkout that persists the token
		undecided := map[*model.Job][]model.Gap{} // persistCredentials values that cannot be read
		for _, step := range ctx.Steps {
			hits, gaps := agentRuns(ctx, step)
			out.Unknowns = append(out.Unknowns, gaps...)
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
			if persisted[step.Job] != "" {
				continue
			}
			path, gaps := persistsToken(step)
			persisted[step.Job] = path
			undecided[step.Job] = append(undecided[step.Job], gaps...)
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

// agentFinding locates a finding at an agent run and notes the conditional block the step
// or its sink is in. YML010 and YML011 add the detail.
func agentFinding(entry string, step *model.Step, h agentHit) Finding {
	f := Finding{
		EntryPoints:    []string{entry},
		Location:       Location{File: h.t.file.Path, Line: h.ref.Line, Column: h.ref.Column},
		SourceOffset:   h.ref.Offset,
		StructuralPath: h.t.path,
		Key:            h.sk.kind + ":" + h.name,
	}
	c := step.Conditional
	if h.sk.cond != nil {
		c = &model.Conditional{File: step.File.Path, Line: h.sk.cond.Line}
	}
	if c != nil {
		f.Conditional = &Position{File: c.File, Line: c.Line}
	}
	return f
}

func yml010Finding(entry string, step *model.Step, h agentHit, creds []string) Finding {
	f := agentFinding(entry, step, h)
	f.Detail = fmt.Sprintf("Step %s runs the AI agent %s non-interactively with %s.", step.Path, h.name, strings.Join(creds, " and "))
	if h.t.path != step.Path {
		f.Detail = fmt.Sprintf("A template parameter passed into step %s (%s) runs the AI agent %s non-interactively with %s.", step.Path, step.File.Path, h.name, strings.Join(creds, " and "))
	}
	if f.Conditional != nil {
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", f.Conditional.File, f.Conditional.Line)
	}
	return f
}
