// Package report writes reports and sanitizes text for logs.
package report

import (
	"regexp"
	"strings"
	"unicode"
)

// '##vso[' and '##[' anywhere in a line are Azure Pipelines logging commands (the agent
// matches them ordinally, anywhere in the line).
var azureCommand = regexp.MustCompile(`##(vso)?\[`)

// LogSafe makes one value safe to print on a single CI log line (SPEC §2.4):
//   - control characters (line breaks, ANSI escapes, C0/C1), Unicode line and paragraph
//     separators and bidirectional controls become U+FFFD; tabs become spaces;
//   - Azure Pipelines markers are broken up as '## [' / '## vso[';
//   - a GitHub Actions '::' after leading whitespace (the runner trims Unicode whitespace)
//     becomes ': :'.
//
// It is not a redaction: what may be printed at all is decided by the output allow-list.
func LogSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case unicode.IsControl(r), unicode.In(r, unicode.Zl, unicode.Zp), isBidiControl(r):
			return '\uFFFD'
		}
		return r
	}, s)
	s = azureCommand.ReplaceAllStringFunc(s, func(m string) string { return "## " + m[2:] })
	rest := strings.TrimLeftFunc(s, unicode.IsSpace)
	if strings.HasPrefix(rest, "::") {
		s = s[:len(s)-len(rest)] + ": :" + rest[2:]
	}
	return s
}

func isBidiControl(r rune) bool {
	return (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069') || r == '\u200E' || r == '\u200F' || r == '\u061C'
}
