package servertext

import (
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		secrets []string
		want    string
	}{
		{"plain sentence", "This Token is paused.", nil, "This Token is paused."},
		{"trimmed", "  paused \n", nil, "paused"},
		{"blank", " \n\t ", nil, ""},
		{"Token Secret shape", "use pm_abc-DEF_1 now", nil, "use [redacted] now"},
		{"Token Secret ending in hyphen", "use pm_s2_abc-DEF- now", nil, "use [redacted] now"},
		{"exact secret", "secret plain-value here", []string{" plain-value "}, "secret [redacted] here"},
		{"empty secret ignored", "keep me", []string{"", "  "}, "keep me"},
		{"line breaks and tabs", "a\nb\rc\td", nil, `a\nb\rc\td`},
		{"terminal escape", "a\x1b[31mb\x07", nil, `a\u001b[31mb\u0007`},
		{"invisible formatting", "a\u202eb\u200bc", nil, `a\u202eb\u200bc`},
		{"line separator", "a\u2028b", nil, `a\u2028b`},
		{"paragraph separator", "a\u2029b", nil, `a\u2029b`},
		{"supplementary formatting", "a\U000E0001b", nil, `a\U000e0001b`},
		{"invalid UTF-8", "a\xffb", nil, `a\xffb`},
		{"replacement character kept", "a\uFFFDb", nil, "a\uFFFDb"},
		{"bounded", strings.Repeat("é", MaxRunes+1), nil, strings.Repeat("é", MaxRunes-1) + "…"},
		{"exactly the bound", strings.Repeat("é", MaxRunes), nil, strings.Repeat("é", MaxRunes)},
		{"redacted before the cut", strings.Repeat("a", MaxRunes-5) + " pm_secret_value", nil, strings.Repeat("a", MaxRunes-5) + " [re…"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Line(tc.value, tc.secrets...); got != tc.want {
				t.Fatalf("Line(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}
