package rules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

var yml008 = Rule{
	ID:        "YML008",
	Title:     "Downloaded script run without verification",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-3"},
	Rationale: "A script fetched at run time and piped straight into an interpreter runs whatever the server returns at that moment, with the job's identity, token and secrets. " +
		"Nothing pins or verifies it: a compromised or hijacked host, a changed redirect or a moved tag changes the code that runs, and the pipeline file shows no change.",
	Remediation: "Download to a file, verify its SHA-256 against a value committed in the repository, then run the file; or use a pinned package, task or container image instead.",
	Test:        testYML008,
}

// downloadRun is a download whose output an interpreter parses as code, within one command
// line (not across an unquoted ';'); group 1 is the interpreter. stdin: the interpreter's
// arguments decide whether it reads its program from standard input (stdinCode).
var downloadRun = []struct {
	re    *regexp.Regexp
	stdin bool
}{
	{regexp.MustCompile(`(?i)\b(?:curl|wget)\b(?:'[^'\r\n]*'|"[^"\r\n]*"|[^|;'"\r\n])*\|\s*(?:sudo\s+(?:(?:-[ugCDhpRrTU]\s+\S+|-\S+)\s+)*)?(?:\S*/)?(?:env\s+(?:-\S+\s+)*(?:\S*/)?)?((?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)\b`), true},
	{regexp.MustCompile(`(?i)\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b(?:'[^'\r\n]*'|"[^"\r\n]*"|[^|;'"\r\n])*\|\s*(iex|Invoke-Expression)\b`), false},
	{regexp.MustCompile(`(?i)\b(iex|Invoke-Expression)\b[\s(]*(?:\(\s*New-Object\s+(?:System\.)?Net\.WebClient\s*\)\s*\.\s*DownloadString|(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b)`), false},
	{regexp.MustCompile(`(?i)\b((?:ba|z|da|k)?sh)\s+(?:-c\s+["']?\$\(|(?:-\S+\s+)*<\()\s*(?:curl|wget)\b`), false},
}

// Only exclude simple literal commands. In particular, -o - writes to stdout, more URLs
// may have their own destinations, and quoted '<' or a different fd need not redirect stdin.
var (
	curlToFile = regexp.MustCompile(`^curl[ \t]+(?:-[fsSL]+[ \t]+)*(?:-o[ \t]+|--output(?:=|[ \t]+))([A-Za-z0-9_./-]+)[ \t]+https?://[A-Za-z0-9_./:%?=~-]+[ \t]*\|`)
	nullInput  = regexp.MustCompile(`^(?:[ \t]+-[a-zA-Z]+)*[ \t]+0?<[ \t]*/dev/null[ \t]*(?:$|[;|&#])`)
)

// Use Unix paths even on Windows. A remaining leading .. could reach a device from
// the agent's working directory; /dev and /proc may alias the pipe itself.
func fileDestination(dest string) bool {
	p := path.Clean(dest)
	return p != "-" && p != ".." && !strings.HasPrefix(p, "../") &&
		p != "/dev" && !strings.HasPrefix(p, "/dev/") && p != "/proc" && !strings.HasPrefix(p, "/proc/")
}

// redirection is a word the shell consumes before starting the interpreter (2>/dev/null, <in).
var redirection = regexp.MustCompile(`^[0-9]*(?:[<>]|&>)`)

// inlineFlags are the options that give an interpreter its program (or, for -n, run nothing)
// instead of reading it from standard input.
func inlineFlags(interpreter string) string {
	switch i := strings.ToLower(interpreter); {
	case strings.HasSuffix(i, "sh"):
		return "cn"
	case strings.HasPrefix(i, "python"):
		return "cm"
	case i == "node":
		return "ep"
	case i == "php":
		return "r"
	}
	return "e" // perl, ruby
}

// operandFlags are options that take the next word as their value (shell -o/+o, python -W/-X).
func operandFlags(interpreter string) string {
	switch i := strings.ToLower(interpreter); {
	case strings.HasSuffix(i, "sh"):
		return "oO"
	case strings.HasPrefix(i, "python"):
		return "WX"
	}
	return ""
}

// stdinCode reports whether an interpreter given the rest of the command line reads its
// program from standard input: no inline program (or -n), no script operand, no long option
// that exits (--version, --help). Letters are read one by one: an option that takes a value
// ends the group (the rest, or the next word, is its value). A shell's +letters unset options
// (+o takes a value). For a shell, -s makes the operands its arguments; after --, an operand
// is a script.
func stdinCode(interpreter, rest string) bool {
	inline, operand := inlineFlags(interpreter), operandFlags(interpreter)
	shell := strings.HasSuffix(strings.ToLower(interpreter), "sh")
	words := shellWords(rest)
	stdin, noexec := false, false // -s seen; -n in force (the last of -n and +n wins)
	for i := 0; i < len(words); i++ {
		w := words[i].text
		switch {
		case redirection.MatchString(w):
			if strings.HasSuffix(w, ">") || strings.HasSuffix(w, "<") {
				i++ // the target is the next word
			}
		case w == "-":
			return !noexec
		case w == "--":
			return !noexec && (stdin || i+1 == len(words))
		case w == "--version" || w == "--help":
			return false
		case strings.HasPrefix(w, "--"):
		case shell && len(w) > 1 && w[0] == '+':
			noexec = noexec && !strings.Contains(w, "n")
			if strings.HasSuffix(w, "o") || strings.HasSuffix(w, "O") {
				i++ // +o and +O take the option name
			}
		case len(w) > 1 && w[0] == '-':
			for j := 1; j < len(w); j++ {
				c := w[j]
				if strings.IndexByte(operand, c) >= 0 {
					if j == len(w)-1 {
						i++ // the value is the next word
					}
					break
				}
				if shell && c == 'n' {
					noexec = true
					continue
				}
				if strings.IndexByte(inline, c) >= 0 {
					return false
				}
				stdin = stdin || shell && c == 's'
			}
		default:
			return stdin && !noexec // an operand: the shell's argument after -s, else a script
		}
	}
	return !noexec
}

// shellMacro matches an Azure Pipelines macro $(name) at the start of the text. The agent
// replaces it before the shell runs, so the macro is part of a word and its ) is not a
// separator.
var shellMacro = regexp.MustCompile(`^\$\([A-Za-z0-9_.-]+\)`)

// shellExpansion returns the length of a macro or command substitution $(…) at the start of
// the text, or 0: both are one word of the command line, and the text inside them does not
// end it. The inner command is read on its own, from its own match.
func shellExpansion(text string) int {
	if !strings.HasPrefix(text, "$(") {
		return 0
	}
	depth, quote := 0, byte(0)
	for i := 1; i < len(text); i++ {
		switch c := text[i]; {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\' && i+1 < len(text):
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i + 1
			}
		case c == '\n':
			return 0
		}
	}
	return 0
}

// shellWord is one word of a command line, after quote removal.
type shellWord struct {
	text   string
	quoted bool // any part of it was inside quotes
}

// shellWords splits the rest of a command line into words, quotes removed, up to the first
// unquoted separator (; & | ) or a # that starts a word) outside an expansion.
func shellWords(rest string) []shellWord {
	var words []shellWord
	var w strings.Builder
	in, wasQuoted, unclosed, quote := false, false, false, byte(0)
	flush := func() {
		if in {
			words = append(words, shellWord{w.String(), wasQuoted})
			w.Reset()
			in, wasQuoted = false, false
		}
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		expansion := 0
		if c == '$' && quote == 0 {
			if unclosed {
				expansion = len(shellMacro.FindString(rest[i:]))
			} else {
				expansion = shellExpansion(rest[i:])
				// Only the first unclosed $( reads to the end of the line, not every one.
				unclosed = expansion == 0 && strings.HasPrefix(rest[i:], "$(")
			}
		}
		switch {
		case quote == '"' && c == '\\' && i+1 < len(rest):
			i++
			w.WriteByte(rest[i])
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			w.WriteByte(c)
		case c == '"' || c == '\'':
			quote, in, wasQuoted = c, true, true
		case c == ' ' || c == '\t':
			flush()
		case expansion > 0:
			w.WriteString(rest[i : i+expansion])
			i += expansion - 1
			in = true
		case c == '#' && !in:
			return words // a comment starts a word
		case strings.IndexByte(";&|)", c) >= 0:
			flush()
			return words
		case c == '\\' && i+1 < len(rest):
			i++
			w.WriteByte(rest[i])
			in = true
		default:
			w.WriteByte(c)
			in = true
		}
	}
	flush()
	return words
}

func testYML008(run *model.Run, _ map[string]any) Output {
	var out Output
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			out.Unknowns = append(out.Unknowns, inlineScripts(ctx, step, func(sk sink, t located, text string) {
				for _, d := range downloadRun {
					refs := t.file.Find(t.node, d.re)
					for i, m := range d.re.FindAllStringSubmatchIndex(text, -1) {
						if d.stdin {
							rest, _, _ := strings.Cut(text[m[1]:], "\n")
							if !stdinCode(text[m[2]:m[3]], rest) || nullInput.MatchString(rest) {
								continue
							}
							if dest := curlToFile.FindStringSubmatch(text[m[0]:m[2]]); dest != nil && fileDestination(dest[1]) {
								continue
							}
						}
						f := yml008Finding(ctx.Entry, step, sk, t, refs[i])
						f.Commented = commented(text, m[0])
						out.Findings = append(out.Findings, f)
					}
				}
			})...)
		}
	}
	return out
}

func yml008Finding(entry string, step *model.Step, sk sink, t located, ref yamlx.Ref) Finding {
	interpreter := strings.ToLower(ref.Name)
	f := scriptFinding(entry, step, sk, t, ref, sk.kind+":"+interpreter)
	f.Detail = fmt.Sprintf("Step %s downloads a script and runs it with %s without verifying it.", step.Path, interpreter)
	if t.path != step.Path {
		f.Detail = fmt.Sprintf("A template parameter passed into step %s (%s) downloads a script and runs it with %s without verifying it.", step.Path, step.File.Path, interpreter)
	}
	if f.Conditional != nil {
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", f.Conditional.File, f.Conditional.Line)
	}
	return f
}
