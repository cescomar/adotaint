package rules

import (
	"fmt"
	"regexp"
	"slices"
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
// prompt on stdin, or a quoted first operand (a positional prompt, headless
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
		"codex":        {name: "codex", words: []string{"exec", "e", "review"}},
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
	agentPrefix = regexp.MustCompile(`(?i)^(?:\$[a-z_][\w:]*[ \t]*=[ \t]*|` +
		`(?:if|then|else|elif|do|while|until|!|sudo|timeout|env)[ \t]+|` +
		`(?:[a-z_]\w*=(?:"[^"]*"|'[^']*'|\S*)|exec|time|nohup|command|` + packageLauncher + `)` + launcherOptions + `)`)
	sudoOperand    = regexp.MustCompile(`^(?:-[ugCDhpRrTU]|--(?:user|group|host|prompt|role|type|chdir|chroot|close-from|command-timeout))[ \t]+`)
	envOperand     = regexp.MustCompile(`^(?:-u|--unset)[ \t]+`)
	timeoutOperand = regexp.MustCompile(`^(?:-[ks]|--kill-after|--signal)[ \t]+`)
	launcherWord   = regexp.MustCompile(`^(?:"[^"]*"|'[^']*'|\S+)[ \t]+`)
	timeoutLength  = regexp.MustCompile(`(?i)^\d+(?:\.\d+)?[smhd]?[ \t]+`)
)

// agentPosition accepts only launchers (package launchers included) and a possible path
// before the command. Consume mandatory operands before looking for another launcher:
// in sudo -u agent, agent is the user, not the command.
func agentPosition(before string) bool {
	rest := before
	for rest != "" {
		prefix := agentPrefix.FindString(rest)
		if prefix == "" {
			// The command word can be quoted; the path rule applies to it unquoted.
			word := strings.TrimLeft(rest, `"'`)
			if q := rest[0]; (q == '"' || q == '\'') && strings.IndexByte(rest[1:], q) < 0 {
				word = strings.NewReplacer(" ", "_").Replace(word) // spaces of a quoted path
			}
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
		case "env":
			operand = envOperand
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

// Gemini options taking a value, not a positional prompt:
// https://geminicli.com/docs/cli/cli-reference/#cli-options
// https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md
// https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/config.ts
func geminiValueFlag(word string) bool {
	switch word {
	case "--model", "-m", "--prompt", "-p", "--prompt-interactive", "-i", "--worktree", "-w",
		"--approval-mode", "--allowed-mcp-server-names", "--allowed-tools", "--extensions", "-e",
		"--resume", "-r", "--delete-session", "--include-directories", "--output-format", "-o",
		"--policy", "--admin-policy", "--session-file", "--session-id", "--sandbox-image",
		"--proxy", "--telemetry-target", "--telemetry-otlp-endpoint", "--telemetry-otlp-protocol",
		"--telemetry-outfile", "--fake-responses", "--fake-responses-non-strict", "--record-responses":
		return true
	}
	return false
}

// agentRun returns the canonical name of a headless run at text[start:end] and where its
// command starts in text, or "" and 0.
// The name must stand alone (not ssh-agent or claude.md); the generic alias agent and
// Gemini's positional prompt need command position, so that prose in a quoted argument
// (… via Gemini CLI. Build: …) is not a run. After joining escaped lines, Copilot and
// Gemini accept stdin from an unquoted redirect or a pipe, including a pipe on the previous
// line or through a package launcher. Gemini also accepts a quoted first operand as its
// prompt, not an option's value. Quotes are removed only around the command word: the quote
// opens it, in command position, and closes at its end, so a quoted argument is not a
// command.
// Flags and subcommands are case-sensitive.
func agentRun(name, text string, start, end int) (string, int) {
	if start > 0 && strings.IndexByte("-.", text[start-1]) >= 0 || end < len(text) && strings.IndexByte(`-./\`, text[end]) >= 0 {
		return "", 0
	}
	line0 := strings.LastIndexByte(text[:start], '\n') + 1
	if prev := strings.TrimRight(text[:line0], " \t\n"); strings.HasSuffix(prev, "|") {
		line0 = strings.LastIndexByte(prev, '\n') + 1
	}
	before := text[line0:start]
	from := commandAt(before)
	cmd := line0 + from
	command := agentPosition(strings.TrimLeft(before[from:], " \t\n"))
	if name == "agent" && !command {
		return "", 0
	}
	cli := agentCLIs[name]
	rest := text[end:]
	rest = rest[len(nameVersion.FindString(rest[:min(len(rest), 100)])):]
	if q := quoteAt(before); q != 0 && command && strings.HasPrefix(rest, string(q)) {
		// The closing quote of the quoted command word, or of the -c argument it ends.
		rest = rest[1:]
	}
	if !wordEnds(rest) || strings.HasPrefix(strings.TrimLeft(rest, " \t"), "=") {
		return "", 0 // a quoted value, or an assignment: GEMINI=x and @{ Gemini = "…" }
	}
	line := commandLine(rest)
	words := shellWords(line)
	if cli.stdin && !managementCommand(words) && (command || quoteAt(before) == 0) {
		if target, ok := lastInput(line); ok {
			tail, null := strings.CutPrefix(strings.TrimLeft(target, " \t"), "/dev/null")
			if !null || tail != "" && strings.IndexByte(" \t;|&#)<>", tail[0]) < 0 {
				return cli.name, cmd
			}
		} else if command && piped(before[:from]) {
			return cli.name, cmd
		}
	}
	// In command position, Gemini's first operand is its prompt when it is quoted, whatever
	// it holds; an unquoted first operand is a subcommand or a word of surrounding prose.
	prompt, skip := cli.quoted && command, false
	for i, w := range words {
		redirect := redirection.MatchString(w.text)
		if prompt && !skip && !redirect && !strings.HasPrefix(w.text, "-") &&
			(i == 0 || !geminiValueFlag(words[i-1].text)) {
			if w.quoted {
				return cli.name, cmd
			}
			prompt = false
		}
		skip = redirect && (strings.HasSuffix(w.text, "<") || strings.HasSuffix(w.text, ">")) // its target
		for _, f := range cli.words {
			if w.text == f || strings.HasPrefix(f, "--") && strings.HasPrefix(w.text, f+"=") {
				return cli.name, cmd
			}
		}
	}
	return "", 0
}

// managementCommand reports whether a command line manages the CLI itself instead of
// running it on a prompt: those commands read no prompt from standard input.
func managementCommand(words []shellWord) bool {
	if len(words) == 0 {
		return false
	}
	switch strings.ToLower(words[0].text) {
	case "login", "logout", "--version", "extensions", "mcp", "config", "auth", "update", "install":
		return true
	}
	return false
}

// agentHit is one agent run found in a step's scripts.
type agentHit struct {
	name      string
	sk        sink
	t         located
	ref       yamlx.Ref
	commented bool // Finding.Commented
}

// runs reports whether some hit is not in a comment.
func runs(hits []agentHit) bool {
	return slices.ContainsFunc(hits, func(h agentHit) bool { return !h.commented })
}

// maxAgentsPerLine bounds the names read on one logical line: each one reads the whole line.
const maxAgentsPerLine = 64

// agentCandidate is the part of agentRun that needs no scan of the line: a name that
// neither stands alone nor ends its word cannot be a command, whatever precedes it. Only
// candidates count against maxAgentsPerLine, so a key repeated in minified JSON
// ("agent":"x") is not a coverage gap.
func agentCandidate(text string, start, end int) bool {
	if start > 0 && strings.IndexByte("-.", text[start-1]) >= 0 || end < len(text) && strings.IndexByte(`-./\`, text[end]) >= 0 {
		return false
	}
	rest := text[end:]
	rest = rest[len(nameVersion.FindString(rest[:min(len(rest), 100)])):]
	if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
		rest = rest[1:] // a quoted command word, or the -c argument it ends
	}
	return wordEnds(rest) && !strings.HasPrefix(strings.TrimLeft(rest, " \t"), "=")
}

// agentRuns returns every headless agent run in a step's scripts, and the reason codes of
// the sinks and bound texts that cannot be read. YML010 and YML011 share this detection.
func agentRuns(ctx *model.Context, step *model.Step) (hits []agentHit, gaps []model.Gap) {
	type run struct {
		agent string
		cmd   int
	}
	var capped []model.Gap // the names a line holds beyond the cap
	gaps = inlineScripts(ctx, step, func(sk sink, t located, text string) {
		matches := agentCommand.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			return
		}
		refs := t.file.Find(t.node, agentCommand)
		written := text // the lines before joining: a comment never continues on the next one
		text = agentContinuations[shellOf(step)].Replace(text)
		seen := map[run]int{} // one finding per agent per command, not per name: its place in hits, from 1
		lineEnd, onLine := -1, 0
		for i, m := range matches {
			if m[0] > lineEnd {
				onLine, lineEnd = 0, len(text)
				if at := strings.IndexByte(text[m[0]:], '\n'); at >= 0 {
					lineEnd = m[0] + at
				}
			}
			if !agentCandidate(text, m[0], m[1]) {
				continue
			}
			if onLine++; onLine > maxAgentsPerLine {
				if onLine == maxAgentsPerLine+1 {
					capped = append(capped, gapsAt(t.file, t.node, "LimitAgentCommands")...)
				}
				continue
			}
			agent, cmd := agentRun(strings.ToLower(text[m[2]:m[3]]), text, m[0], m[1])
			if agent == "" {
				continue
			}
			hit := agentHit{agent, sk, t, refs[i], commented(written, m[0])}
			switch at := seen[run{agent, cmd}]; {
			case at == 0:
				hits = append(hits, hit)
				seen[run{agent, cmd}] = len(hits)
			case hits[at-1].commented:
				hits[at-1] = hit // a comment joined to the command after it: the command is the finding
			}
		}
	})
	return hits, append(gaps, capped...)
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

// accessToken is the job's OAuth token as a taint source, the one YML009 follows.
var accessToken = sources{names: map[string]string{"system.accesstoken": "System.AccessToken"}}

// tokenInSinks returns the steps that expand the job's OAuth token into their own script
// text or shell-parsed arguments, exactly as YML009 reports it: the agent the step starts
// reads the token from that text. Values that cannot be followed are YML009's gaps.
func tokenInSinks(run *model.Run) map[*model.Step]bool {
	steps := map[*model.Step]bool{}
	scanSources(run, func(*model.Context) sources { return accessToken }, func(h hit) { steps[h.step] = true })
	return steps
}

// runtimeVars returns the variables the steps of a job have set with task.setvariable by
// the time the given step runs, updated as the walk reaches each step: YML001 and YML009
// follow those writes, and so do YML010 and YML011.
func runtimeVars(step *model.Step, set map[*model.Job]map[string]*runtimeVar) map[string]*runtimeVar {
	rt := set[step.Job]
	if rt == nil {
		rt = map[string]*runtimeVar{}
		set[step.Job] = rt
	}
	return rt
}

// setsVariables records what a step writes with task.setvariable for the steps after it.
func setsVariables(ctx *model.Context, step *model.Step, rt map[string]*runtimeVar) []model.Gap {
	sinks, _ := stepSinks(step) // unreadable sinks are already a gap of the agent scan
	return gapsAt(step.File, step.Node, setVariables(ctx, step, sinks, accessToken, rt)...)
}

func testYML010(run *model.Run, _ map[string]any) Output {
	token, inSinks := accessToken, tokenInSinks(run)
	var out Output
	for _, ctx := range run.Contexts {
		persisted := map[*model.Job]string{}           // path of an earlier checkout that persists the token
		undecided := map[*model.Job][]model.Gap{}      // persistCredentials values that cannot be read
		set := map[*model.Job]map[string]*runtimeVar{} // variables written by the steps before this one
		for _, step := range ctx.Steps {
			rt := runtimeVars(step, set)
			hits, gaps := agentRuns(ctx, step)
			out.Unknowns = append(out.Unknowns, gaps...)
			if len(hits) > 0 {
				creds, unknowns := credentials(ctx, step, token, persisted[step.Job], inSinks[step], rt)
				// Gaps only matter when nothing is known to be in reach: a finding already stands.
				if len(creds) == 0 && runs(hits) {
					out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, unknowns...)...)
					out.Unknowns = append(out.Unknowns, undecided[step.Job]...)
				}
				for _, h := range hits {
					if len(creds) > 0 {
						out.Findings = append(out.Findings, yml010Finding(ctx.Entry, step, h, creds))
					}
				}
			}
			// A value written at runtime that cannot be read matters only to a later agent
			// step with no known credential, as an undecidable persistCredentials does.
			undecided[step.Job] = append(undecided[step.Job], setsVariables(ctx, step, rt)...)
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
// into its environment (directly or through variables), the token expanded into the step's
// own text (inSink, as YML009 reports it), the token left in the Git configuration by an
// earlier checkout of the job (persistedBy, "" when none), the sign-in of an Azure service
// connection task. unknowns: values that cannot be followed, and a task whose name is not
// known that is given a service connection.
func credentials(ctx *model.Context, step *model.Step, token sources, persistedBy string, inSink bool, rt map[string]*runtimeVar) (creds, unknowns []string) {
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
				source, _, depth, dyn, _ := trace(m[1], step.Scope, token, rt)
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
	if inSink {
		creds = append(creds, "the job's OAuth token expanded into its own text (YML009)")
	}
	if persistedBy != "" {
		creds = append(creds, fmt.Sprintf("the job's OAuth token left in the Git configuration by step %s (persistCredentials: true)", persistedBy))
	}
	switch name := taskName(step); {
	case step.Kind != "task":
	case name == "azurecli" || name == "azurepowershell":
		creds = append(creds, "the Azure sign-in of the task's service connection")
	case !serviceConnection(step):
	// A task given a service connection, under a name the model cannot resolve, may be an
	// Azure task signed in to it: never clean.
	case yamlx.IsExpression(step.Task):
		unknowns = append(unknowns, "DynamicValue")
	case taskGUID.MatchString(name):
		unknowns = append(unknowns, "UnknownTaskVersion")
	}
	return creds, unknowns
}

// serviceConnection reports whether a task step is given an Azure service connection.
func serviceConnection(step *model.Step) bool {
	return step.Input("azureSubscription") != nil || step.Input("connectedServiceNameARM") != nil
}

// agentFinding locates a finding at an agent run. YML010 and YML011 add the detail.
func agentFinding(entry string, step *model.Step, h agentHit) Finding {
	f := scriptFinding(entry, step, h.sk, h.t, h.ref, h.sk.kind+":"+h.name)
	f.Commented = h.commented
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
