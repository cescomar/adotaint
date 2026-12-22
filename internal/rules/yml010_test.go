package rules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// agentsIn reads a script as YML010 does: the agent runs of every command, deduplicated per
// agent and command, with the shell's line continuations joined first and the same cap of
// names per line. capped reports that the cap was reached.
func agentsIn(script string, shell shellKind) (agents []string, capped bool) {
	text := agentContinuations[shell].Replace(script)
	type run struct {
		agent string
		cmd   int
	}
	seen := map[run]bool{}
	lineEnd, onLine := -1, 0
	for _, m := range agentCommand.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > lineEnd {
			onLine, lineEnd = 0, len(text)
			if at := strings.IndexByte(text[m[0]:], '\n'); at >= 0 {
				lineEnd = m[0] + at
			}
		}
		if onLine++; onLine > maxAgentsPerLine {
			capped = true
			continue
		}
		agent, cmd := agentRun(strings.ToLower(text[m[2]:m[3]]), text, m[0], m[1])
		if agent != "" && !seen[run{agent, cmd}] {
			seen[run{agent, cmd}] = true
			agents = append(agents, agent)
		}
	}
	return agents, capped
}

func TestAgentRun(t *testing.T) {
	cases := []struct {
		script string
		shell  shellKind
		want   []string
	}{
		// Flags, subcommands and standard input.
		{script: "claude -p x", want: []string{"claude"}},
		{script: "codex review --uncommitted", want: []string{"codex"}},
		{script: "codex exec \"fix it\"", want: []string{"codex"}},
		{script: "cat p | copilot", want: []string{"copilot"}},
		{script: "gemini --yolo 2>&1 < p", want: []string{"gemini"}},
		{script: "cat x |& gemini", want: []string{"gemini"}},
		{script: "cat p | timeout 600 gemini --yolo", want: []string{"gemini"}},
		{script: "cat p | sudo -E gemini --yolo", want: []string{"gemini"}},
		{script: "cat p | VAR=x gemini --yolo", want: []string{"gemini"}},
		{script: "cat p | ./node_modules/.bin/gemini --yolo", want: []string{"gemini"}},
		{script: `cat p | "/opt/gemini cli/gemini" --yolo`, want: []string{"gemini"}},
		{script: "Get-Content p | & gemini --yolo", shell: shellPowerShell, want: []string{"gemini"}},
		{script: `npx -y "@openai/codex@latest" exec "x"`, want: []string{"codex"}},
		{script: `& "C:\Program Files\nodejs\claude.cmd" -p x`, shell: shellPowerShell, want: []string{"claude"}},
		{script: `"$(npm prefix -g)/bin/claude" -p x`, want: []string{"claude"}},
		{script: "npx -p @anthropic-ai/claude-code claude -p x", want: []string{"claude"}},
		// A command line inside the argument of -c, -lc or -Command.
		{script: `bash -lc "cat p | gemini --yolo"`, want: []string{"gemini"}},
		{script: `bash -c "cd x && gemini 'a b'"`, want: []string{"gemini"}},
		{script: `pwsh -Command "claude -p x"`, shell: shellPowerShell, want: []string{"claude"}},
		{script: `bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `bash -c 'cat p | gemini'`, want: []string{"gemini"}},
		{script: `bash -lc "cat p | copilot"`, want: []string{"copilot"}},
		{script: `pwsh -Command "Get-Content p | gemini"`, shell: shellPowerShell, want: []string{"gemini"}},
		{script: `bash -c "echo 'q' | gemini"`, want: []string{"gemini"}},
		{script: `/usr/bin/bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `sudo bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `sudo -u bob bash -lc "cat p | gemini --yolo"`, want: []string{"gemini"}},
		{script: `timeout 60 bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `env X=1 bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `exec bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `docker exec web bash -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `if true; then bash -c "cat p | gemini"; fi`, want: []string{"gemini"}},
		{script: `bash -e -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `bash -o pipefail -c "cat p | gemini"`, want: []string{"gemini"}},
		{script: `pwsh -ExecutionPolicy Bypass -Command "Get-Content p | gemini"`, shell: shellPowerShell, want: []string{"gemini"}},
		{script: `"C:\Program Files\PowerShell\7\pwsh.exe" -Command "Get-Content p | gemini"`, shell: shellPowerShell, want: []string{"gemini"}},
		// Only a shell reads its -c argument as commands.
		{script: `git -c "alias.r=!gemini 'a b'" r`},
		{script: `python -c "run('cat p | gemini')"`},
		// Macros, quoted command words, launchers and continuations.
		{script: "claude --model $(m) -p x", want: []string{"claude"}},
		{script: "claude --model $(cat m) -p y", want: []string{"claude"}},
		{script: "claude --model ${M#x/} -p y", want: []string{"claude"}},
		{script: `"claude" --print x`, want: []string{"claude"}},
		{script: `'claude' -p x`, want: []string{"claude"}},
		{script: `"$HOME/.local/bin/claude" --print x`, want: []string{"claude"}},
		{script: `npx -y @google/gemini-cli "summarize the diff"`, want: []string{"gemini"}},
		{script: "pnpm dlx @google/gemini-cli \"a b\"", want: []string{"gemini"}},
		{script: "npx agent -p x", want: []string{"cursor-agent"}},
		{script: "claude \\\n  -p x", want: []string{"claude"}},
		{script: "claude `\n  -p x", shell: shellPowerShell, want: []string{"claude"}},
		// Positional prompts and prefixes.
		{script: `gemini "summarize this diff"`, want: []string{"gemini"}},
		{script: `gemini "$PROMPT"`, want: []string{"gemini"}},
		{script: `gemini --sandbox-image img "a b"`, want: []string{"gemini"}},
		{script: `gemini --telemetry-target local "a b"`, want: []string{"gemini"}},
		{script: `gemini chat "a b"`}, // an unquoted operand first: a subcommand, not a prompt
		{script: `env -u CI gemini "a b"`, want: []string{"gemini"}},
		{script: `$env:R = gemini "a b"`, shell: shellPowerShell, want: []string{"gemini"}},
		{script: `sudo gemini "a b"`, want: []string{"gemini"}},
		{script: `out=$(gemini "a b")`, want: []string{"gemini"}},
		{script: "claude --append-system-prompt \"a\nb\" -p x", want: []string{"claude"}},
		// Not runs: the name is not the command.
		{script: `GEMINI="some value"`},
		{script: "CODEX=1 docker exec -it web sh -e e"},
		{script: `"gemini": { "command": "x y" }`},
		{script: `@{ Gemini = "Google Gemini" }`, shell: shellPowerShell},
		{script: `grep -E "claude|copilot|gemini" f`},
		{script: `git commit -m "Co-authored-by: Copilot <bot@example.com>"`},
		{script: `echo "| Gemini | pass |"`},
		{script: `echo "<h1>GitHub Copilot</h1>"`},
		{script: `az repos pr create --title "Claude & Gemini review" --description "a b"`},
		{script: `jq -n --arg d "Update via Gemini CLI. Build: 1." '{d:$d}'`},
		{script: `echo "use claude" -p x`},
		{script: `git log --author "claude" -p`},
		{script: `"claude"x -p y`},
		{script: "~/claude/bin/x -p y"},
		{script: `C:\claude\run.exe -p x`, shell: shellPowerShell},
		{script: "docker run -d --name agent -p 8080:8080 inbound-agent"},
		// Not runs: the CLI is managed, not run on a prompt.
		{script: "echo $K | copilot login --with-token"},
		{script: "echo y | copilot --version"},
		{script: "yes | gemini extensions install x"},
		{script: "copilot -p x < /dev/null", want: []string{"copilot"}}, // the flag, not stdin
		{script: "copilot < /dev/null"},
	}
	for _, tc := range cases {
		got, _ := agentsIn(tc.script, tc.shell)
		if !slices.Equal(got, tc.want) {
			t.Errorf("agents in %q: got %v, want %v", tc.script, got, tc.want)
		}
	}
}

// A hostile script must not stall the scan: every name reads its own command line, so only
// the first names of a line are read and the rest is a coverage gap.
func TestAgentRunOnManyNames(t *testing.T) {
	script := strings.Repeat("gemini ", 40000) // ~280 KB on one line
	start := time.Now()
	agents, capped := agentsIn(script, shellBash)
	took := time.Since(start)
	if !capped || len(agents) > maxAgentsPerLine {
		t.Fatalf("%d names read, capped %v: want at most %d and a gap", len(agents), capped, maxAgentsPerLine)
	}
	if took > 30*time.Second {
		t.Fatalf("scanning %d bytes took %s", len(script), took)
	}

	// A line of quoted arguments must not be walked back from every one of them.
	script = strings.Repeat(`x -c "y" `, 60000) + `gemini "a b"` // ~410 KB on one line
	start = time.Now()
	agentsIn(script, shellBash)
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("scanning %d bytes of quoted arguments took %s", len(script), took)
	}
}

// An unclosed substitution or a line of quoted words must not make the scan quadratic: a
// hostile script can repeat either of them on one line.
func TestScanOnUnclosedSubstitutions(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"substitutions after an unclosed one", "gemini " + strings.Repeat("$(a ", 250000)},
		{"quoted words before a prompt", strings.Repeat(`a"b"`, 250000) + ` gemini "x y"`},
	} {
		start := time.Now()
		agentsIn(tc.script, shellBash)
		if took := time.Since(start); took > 30*time.Second {
			t.Fatalf("%s: scanning %d bytes took %s", tc.name, len(tc.script), took)
		}
	}
	// The same words are read for the options of a YML008 interpreter.
	options := strings.Repeat("$(a ", 250000)
	start := time.Now()
	stdinCode("bash", options)
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("reading %d bytes of interpreter options took %s", len(options), took)
	}
}

// A quote that never closes must not make every name read the rest of the script: each
// name's command line ends at its own newline.
func TestAgentRunOnUnclosedQuotes(t *testing.T) {
	script := strings.Repeat("gemini \"x\n", 40000) // ~400 KB, one open quote per line
	start := time.Now()
	agentsIn(script, shellBash)
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("scanning %d bytes took %s", len(script), took)
	}
}
