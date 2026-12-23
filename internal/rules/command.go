package rules

import (
	"regexp"
	"strings"
)

// commandAt returns where the command holding the end of text starts: after the last
// separator outside quotes. `$(` opens a command inside double quotes too, and so does the
// quoted argument of an option that takes a command line (bash -c, pwsh -Command).
func commandAt(text string) int {
	type level struct {
		quote byte // the quote open in this command
		close byte // what ends this nesting: ')' or the quote of a command argument
		from  int
	}
	var outer []level
	cur := level{}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case cur.quote == '\'':
			if c == '\'' {
				cur.quote = 0
			}
		case c == '\\':
			i++
		case c == '$' && i+1 < len(text) && text[i+1] == '(':
			if m := shellMacro.FindString(text[i:min(len(text), i+200)]); m != "" {
				i += len(m) - 1
				continue
			}
			outer = append(outer, cur)
			i++
			cur = level{close: ')', from: i + 1}
		case cur.quote == '"':
			if c == '"' {
				cur.quote = 0
			}
		case (c == '"' || c == '\'') && nestedCommand(text[cur.from:i]):
			outer = append(outer, cur)
			cur = level{close: c, from: i + 1}
		case c == '"' || c == '\'':
			cur.quote = c
		case c == cur.close && len(outer) > 0:
			cur, outer = outer[len(outer)-1], outer[:len(outer)-1]
		case strings.IndexByte(";&|({`", c) >= 0:
			cur.from = i + 1
		}
	}
	return cur.from
}

// plainComment is a '#' and plain words. Any other character may end what makes the line look
// like a comment, or run a command in it: a quote or #> opened on an earlier line, ; after
// it, $( or a backtick in a here-document, & or | where the interpreter is cmd.
var plainComment = regexp.MustCompile(`^[ \t]*#[\w \t.,:/!#-]*$`)

// commented reports whether the command at text[at] is on a line that is only a comment, with
// plain words before it, and the line before does not continue on it. A '#' later in a line
// is not read: telling a comment there takes the quoting.
func commented(text string, at int) bool {
	start := strings.LastIndexByte(text[:at], '\n') + 1
	if !plainComment.MatchString(text[start:at]) {
		return false
	}
	before := strings.TrimSuffix(strings.TrimSuffix(text[:start], "\n"), "\r")
	return !strings.HasSuffix(before, `\`) && !strings.HasSuffix(before, "`")
}

// nestedCommand reports whether a quote opening after text holds a command line: the
// argument of a shell's -c (also -lc) or of PowerShell's -Command. Only a shell reads its
// argument as commands, so git -c "alias.x=!claude -p y" is one word.
func nestedCommand(text string) bool {
	rest := strings.TrimRight(text, " \t")
	// The option is a short word: without a blank this close, there is no need to look for
	// the start of a word that may be the whole line.
	if n := len(rest) - len(`"-command"`) - 1; n >= 0 && !strings.ContainsAny(rest[n:], " \t") {
		return false
	}
	// last removes and returns the last word of rest, quotes stripped: a quoted path can
	// hold spaces ("C:\Program Files\PowerShell\7\pwsh.exe" -Command "…").
	last := func() string {
		if rest == "" {
			return ""
		}
		if q := rest[len(rest)-1]; q == '"' || q == '\'' {
			if at := strings.LastIndexByte(rest[:len(rest)-1], q); at >= 0 {
				word := rest[at+1 : len(rest)-1]
				rest = strings.TrimRight(rest[:at], " \t")
				return word
			}
		}
		at := strings.LastIndexAny(rest, " \t")
		word := rest[at+1:]
		rest = strings.TrimRight(rest[:at+1], " \t")
		return word
	}
	switch strings.ToLower(last()) {
	case "-c", "-lc", "-command":
	default:
		return false
	}
	// Back to the start of the command, at most maxCommandWords words: the shell stands
	// before its options, and those may take values (-o pipefail, --rcfile r,
	// -ExecutionPolicy Bypass).
	for n, word := 0, last(); word != "" && n < maxCommandWords; n, word = n+1, last() {
		name := strings.ToLower(word[strings.LastIndexAny(word, `/\`)+1:])
		switch strings.TrimSuffix(name, ".exe") {
		case "sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell":
			return true
		}
	}
	return false
}

// maxCommandWords bounds the search for the command a -c option belongs to: a long line of
// quoted arguments must not be walked back from every one of them.
const maxCommandWords = 32

// maxQuotedLine bounds how far a quoted argument may continue past a newline: beyond it a
// quote is taken as unclosed, so a hostile script cannot make every name scan the rest.
const maxQuotedLine = 4096

// commandLine returns the command line starting at text: up to the first newline outside
// quotes, so a quoted argument written across lines keeps the words after it. A quote that
// does not close within maxQuotedLine of the newline is not one: the line then ends at the
// first newline.
func commandLine(text string) string {
	quote, first := byte(0), -1
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 && first >= 0 && i-first > maxQuotedLine {
			return text[:first]
		}
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\' && quote != 0:
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '\n':
			return text[:i] // outside quotes: the line ends here
		}
		if c == '\n' && first < 0 {
			first = i // inside a quote: where the line ends if the quote never closes
		}
	}
	if quote != 0 && first >= 0 {
		return text[:first]
	}
	return text
}

// piped reports whether the text before a command ends with a single pipe (|, |&, or
// PowerShell's | &).
func piped(before string) bool {
	b := strings.TrimRight(before, " \t\n")
	b = strings.TrimRight(strings.TrimSuffix(b, "&"), " \t")
	return strings.HasSuffix(b, "|") && !strings.HasSuffix(b, "||")
}

// lastInput returns the text after the last unquoted stdin redirection of a command line.
func lastInput(line string) (target string, ok bool) {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '&' && (i > 0 && line[i-1] == '>' || i+1 < len(line) && line[i+1] == '>'):
		case strings.IndexByte(";&|)", c) >= 0:
			return
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return
		case c == '<':
			j := i
			if j > 0 && line[j-1] == '0' {
				j--
			}
			if j == 0 || line[j-1] == ' ' || line[j-1] == '\t' {
				target, ok = line[i+1:], true
			}
		}
	}
	return
}

var nameVersion = regexp.MustCompile(`^@[\w.^~*-]+`)
