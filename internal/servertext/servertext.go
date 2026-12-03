// Package servertext makes a sentence PackageMaze sends safe to print on a
// terminal or in a report.
package servertext

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxRunes bounds a printed sentence; a longer one is cut and ends with "…".
const MaxRunes = 400

const redacted = "[redacted]"

var tokenSecretPattern = regexp.MustCompile(`\bpm_[A-Za-z0-9_-]+\b`)

// Line returns value as one bounded line: every PackageMaze Token Secret shape
// and each given secret is redacted first, then line breaks (including the
// Unicode line and paragraph separators), control and invisible formatting
// characters are escaped, then the result is cut to
// MaxRunes. It returns "" when nothing printable remains.
func Line(value string, secrets ...string) string {
	value = tokenSecretPattern.ReplaceAllString(value, redacted)
	for _, secret := range secrets {
		if secret = strings.TrimSpace(secret); secret != "" {
			value = strings.ReplaceAll(value, secret, redacted)
		}
	}
	value = escape(strings.TrimSpace(value))
	if utf8.RuneCountInString(value) > MaxRunes {
		runes := []rune(value)
		value = strings.TrimSpace(string(runes[:MaxRunes-1])) + "…"
	}
	return value
}

func escape(value string) string {
	var out strings.Builder
	for index, r := range value {
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(value[index:], "\uFFFD"):
			fmt.Fprintf(&out, `\x%02x`, value[index])
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case unicode.IsControl(r), unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			if r <= 0xFFFF {
				fmt.Fprintf(&out, `\u%04x`, r)
			} else {
				fmt.Fprintf(&out, `\U%08x`, r)
			}
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
