package doctor

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

type Format string

const (
	FormatMarkdown Format = "markdown"
	FormatJSON     Format = "json"
)

func ParseFormat(value string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(value))) {
	case "", FormatMarkdown:
		return FormatMarkdown, nil
	case FormatJSON:
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("format must be markdown or json")
	}
}

// Write renders the report. Everything passes through redaction once more at
// the boundary so no code path can print a Token Secret.
func Write(report Report, format Format, writer io.Writer, tokenValues ...string) error {
	if writer == nil {
		writer = io.Discard
	}
	var rendered string
	switch format {
	case "", FormatMarkdown:
		rendered = renderMarkdown(report)
	case FormatJSON:
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		rendered = escapeJSONUnsafeRunes(string(encoded)) + "\n"
	default:
		return fmt.Errorf("format must be markdown or json")
	}
	_, err := io.WriteString(writer, redactText(rendered, tokenValues...))
	return err
}

func renderMarkdown(report Report) string {
	var out strings.Builder
	out.WriteString("# maze doctor\n\n")
	out.WriteString(fmt.Sprintf("**%s**: %s\n", escapeInline(string(report.Status)), escapeInline(statusSentence(report))))
	if len(report.Feeds) > 0 {
		out.WriteString("\n## Feeds\n\n")
		for _, feed := range report.Feeds {
			out.WriteString(fmt.Sprintf("- %s (%s) at %s, named by %s\n", escapeInline(feed.Slug()), protocolLabel(feed.Protocol), escapeInline(feed.BaseURL), escapeInline(strings.Join(feed.Sources, ", "))))
		}
	}
	if len(report.Checks) > 0 {
		out.WriteString("\n## Checks\n\n")
		for _, item := range report.Checks {
			scope := ""
			if item.Feed != "" {
				scope = " " + escapeInline(item.Feed)
			}
			out.WriteString(fmt.Sprintf("- **%s** `%s`%s: %s\n", escapeInline(string(item.Status)), escapeInline(item.Code), scope, escapeInline(item.Summary)))
			out.WriteString(fmt.Sprintf("  Next step: %s\n", escapeInline(item.Remediation)))
		}
	}
	out.WriteString("\n## Token\n\n")
	out.WriteString(escapeInline(tokenSentence(report.Token)) + "\n")
	out.WriteString("\n## Configuration read\n\n")
	if len(report.Configuration) == 0 {
		out.WriteString(fmt.Sprintf("No package-client configuration was found in %s.\n", escapeInline(report.Directory)))
	}
	for _, declaration := range report.Configuration {
		out.WriteString(fmt.Sprintf("- %s %s: %s (%s)\n", escapeInline(declaration.Source), escapeInline(declaration.Setting), escapeInline(declaration.URL), escapeInline(declaration.Client)))
	}
	if len(report.NotChecked) > 0 {
		out.WriteString("\n## Not checked\n\n")
		for _, item := range report.NotChecked {
			out.WriteString(fmt.Sprintf("- `%s`: %s\n", escapeInline(item.Check), escapeInline(item.Reason)))
		}
	}
	out.WriteString("\n## Next step\n\n")
	out.WriteString(escapeInline(report.NextStep) + "\n")
	out.WriteString("\nDocs: " + escapeInline(strings.Join(report.Docs, ", ")) + "\n")
	return out.String()
}

// escapeInline ensures a rendered Markdown line cannot inject raw newlines,
// ANSI/C1 control sequences, or Unicode BiDi/line-separator characters.
func escapeInline(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); {
		r, width := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && width == 1 {
			fmt.Fprintf(&out, `\x%02x`, value[i])
			i++
			continue
		}
		switch {
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			writeJSONUnicodeEscape(&out, r)
		default:
			out.WriteRune(r)
		}
		i += width
	}
	return out.String()
}

// escapeJSONUnsafeRunes escapes DEL, C1 controls, Unicode Cf (BiDi), and
// Zl/Zp runes inside serialized JSON using standard \uXXXX notation.
func escapeJSONUnsafeRunes(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	for _, r := range raw {
		if r == 0x7f || (r >= 0x80 && unicode.IsControl(r)) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			writeJSONUnicodeEscape(&out, r)
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func writeJSONUnicodeEscape(out *strings.Builder, r rune) {
	if r <= 0xFFFF {
		fmt.Fprintf(out, `\u%04x`, r)
		return
	}
	high, low := utf16.EncodeRune(r)
	fmt.Fprintf(out, `\u%04x\u%04x`, high, low)
}

func statusSentence(report Report) string {
	if report.Status == StatusNotSetUp {
		return "no committed configuration or environment variable points a package client at PackageMaze."
	}
	feeds := make([]string, 0, len(report.Feeds))
	for _, feed := range report.Feeds {
		feeds = append(feeds, feed.Slug())
	}
	failed := countStatus(report.Checks, StatusFail)
	warnings := countStatus(report.Checks, StatusWarning)
	if report.projectRead && len(feeds) == 0 {
		return fmt.Sprintf("no PackageMaze Feed is in effect; %s, %s.", plural(failed, "check failed", "checks failed"), plural(warnings, "warning", "warnings"))
	}
	if failed == 0 && warnings == 0 {
		return fmt.Sprintf("PackageMaze is configured (%s); all %d checks passed.", strings.Join(feeds, ", "), len(report.Checks))
	}
	return fmt.Sprintf("PackageMaze is configured (%s); %s, %s.", strings.Join(feeds, ", "), plural(failed, "check failed", "checks failed"), plural(warnings, "warning", "warnings"))
}

func plural(count int, singular string, pluralForm string) string {
	if count == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", count, pluralForm)
}

func protocolLabel(protocol ArtifactProtocol) string {
	switch protocol {
	case ProtocolNpm:
		return "npm"
	case ProtocolPyPI:
		return "PyPI"
	case ProtocolHex:
		return "Hex"
	case ProtocolNuGet:
		return "NuGet"
	case ProtocolMaven:
		return "Maven"
	default:
		return "protocol not determined"
	}
}

func tokenSentence(token TokenStatus) string {
	credentials := strings.Join(token.ClientCredentials, ", ")
	switch {
	case token.Present && credentials != "":
		return fmt.Sprintf("%s Package-client credential variables also set: %s.", tokenSourceSentence(token), credentials)
	case token.Present:
		return tokenSourceSentence(token)
	case credentials != "":
		return fmt.Sprintf("%s Package-client credential variables set: %s.", tokenMissingSentence(token), credentials)
	default:
		return fmt.Sprintf("%s No package-client credential variable is set.", tokenMissingSentence(token))
	}
}

func tokenMissingSentence(token TokenStatus) string {
	if token.EnvEmpty {
		return fmt.Sprintf("%s is set but empty, so it holds no Token.", token.Env)
	}
	return fmt.Sprintf("%s is not set.", token.Env)
}
