package doctor

import (
	"fmt"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

// mix.exs is Elixir code, and maze doctor never runs it. The reader below
// splits it into tokens so comments, docs, and strings cannot be mistaken for
// settings, then looks for the few literal shapes a Hex setting takes.
// Anything computed is reported as not determined.

type mixTokenKind int

const (
	mixPunctuation mixTokenKind = iota
	mixIdentifier
	mixKeyword // name: as in a keyword list
	mixAtom
	mixString
	mixOpaque // a string with interpolation, a sigil, or another literal
)

type mixToken struct {
	kind mixTokenKind
	text string
}

func (t mixToken) is(text string) bool {
	return t.kind == mixPunctuation && t.text == text
}

type mixProject struct {
	settings hexSettings
	appsPath string
	dynamic  []string
}

var mixHexKeys = []hexKey{hexTrustedMirror, hexMirror, hexAPIURL, hexAPIKey, hexReposKey, hexUnsafeRegistry, hexNoVerifyOrigin}

func readMixProject(file projectFile) mixProject {
	tokens := mixTokens(file.content)
	project := mixProject{settings: hexSettings{}}
	safePath := servertext.Line(file.path)
	for index, token := range tokens {
		if token.kind != mixKeyword || index+1 >= len(tokens) {
			continue
		}
		next := tokens[index+1]
		switch token.text {
		case "apps_path":
			if next.kind == mixString && project.appsPath == "" {
				project.appsPath = next.text
			}
		case "hex":
			// hex: :name in a dependency renames the package and is not a setting.
			if next.kind == mixAtom || next.kind == mixString {
				continue
			}
			start := index + 1
			if next.kind == mixIdentifier {
				start = mixFunctionList(tokens, next.text)
			}
			if start < 0 || !tokens[start].is("[") {
				project.dynamic = append(project.dynamic, fmt.Sprintf("%s sets hex: from code, so its Hex settings were not determined.", safePath))
				continue
			}
			project.readHexList(file.path, tokens, start)
		}
	}
	return project
}

// mixFunctionList finds the list a function without arguments returns when its
// body is that list: defp hex do [ ... ] or defp hex, do: [ ... ].
func mixFunctionList(tokens []mixToken, name string) int {
	for index := 0; index+2 < len(tokens); index++ {
		if tokens[index].kind != mixIdentifier || (tokens[index].text != "def" && tokens[index].text != "defp") || tokens[index+1].kind != mixIdentifier || tokens[index+1].text != name {
			continue
		}
		next := index + 2
		if next+1 < len(tokens) && tokens[next].is("(") && tokens[next+1].is(")") {
			next += 2
		}
		if next < len(tokens) && tokens[next].is(",") {
			next++
		}
		if next+1 < len(tokens) && tokens[next].text == "do" && (tokens[next].kind == mixIdentifier || tokens[next].kind == mixKeyword) {
			return next + 1
		}
		return -1
	}
	return -1
}

// readHexList reads the literal values of a keyword list that starts at the
// bracket tokens[start].
func (m *mixProject) readHexList(source string, tokens []mixToken, start int) {
	depth := 0
	for index := start; index < len(tokens); index++ {
		token := tokens[index]
		switch {
		case token.is("[") || token.is("{") || token.is("("):
			depth++
			continue
		case token.is("]") || token.is("}") || token.is(")"):
			depth--
			if depth == 0 {
				return
			}
			continue
		}
		if depth != 1 || token.kind != mixKeyword || !slices.Contains(mixHexKeys, hexKey(token.text)) || index+2 >= len(tokens) {
			continue
		}
		key := hexKey(token.text)
		if _, taken := m.settings[key]; taken {
			continue
		}
		value, after := tokens[index+1], tokens[index+2]
		literal := (after.is(",") || after.is("]")) && (value.kind == mixString || (value.kind == mixIdentifier && (value.text == "true" || value.text == "false" || value.text == "nil")))
		if literal && (value.text == "nil" || value.text == "false") && value.kind == mixIdentifier {
			continue
		}
		setting := hexValue{source: source, client: "mix", setting: "hex." + token.text, dynamic: !literal, repository: hexDefaultRepoName}
		if literal {
			setting.raw = strings.TrimSpace(value.text)
			if setting.raw == "" {
				continue
			}
		} else {
			m.dynamic = append(m.dynamic, fmt.Sprintf("%s sets hex.%s from code, so its value was not determined.", servertext.Line(source), token.text))
		}
		m.settings[key] = setting
	}
}

func isMixNameByte(character byte) bool {
	return character == '_' || character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character >= 0x80
}

func mixTokens(text string) []mixToken {
	var tokens []mixToken
	for index := 0; index < len(text); {
		character := text[index]
		switch {
		case character == ' ' || character == '\t' || character == '\r' || character == '\n':
			index++
		case character == '#':
			for index < len(text) && text[index] != '\n' {
				index++
			}
		case character == '"' || character == '\'':
			value, plain, end := mixQuoted(text, index)
			index = end
			kind := mixString
			if !plain || character == '\'' {
				kind = mixOpaque
			}
			if index < len(text) && text[index] == ':' && (index+1 == len(text) || text[index+1] != ':') && kind == mixString {
				kind = mixKeyword
				index++
			}
			tokens = append(tokens, mixToken{kind: kind, text: value})
		case character == '~' && index+1 < len(text) && isMixNameByte(text[index+1]):
			index = mixSigilEnd(text, index)
			tokens = append(tokens, mixToken{kind: mixOpaque})
		case character == '?' && index+1 < len(text):
			index += 2
			if text[index-1] == '\\' {
				index++
			}
			tokens = append(tokens, mixToken{kind: mixOpaque})
		case character == ':' && index+1 < len(text) && isMixNameByte(text[index+1]):
			end := index + 1
			for end < len(text) && isMixNameByte(text[end]) {
				end++
			}
			tokens = append(tokens, mixToken{kind: mixAtom, text: text[index+1 : end]})
			index = end
		case character == ':' && index+1 < len(text) && text[index+1] == '"':
			value, _, end := mixQuoted(text, index+1)
			tokens = append(tokens, mixToken{kind: mixAtom, text: value})
			index = end
		case isMixNameByte(character):
			end := index
			for end < len(text) && isMixNameByte(text[end]) {
				end++
			}
			if end < len(text) && (text[end] == '?' || text[end] == '!') {
				end++
			}
			name := text[index:end]
			kind := mixIdentifier
			index = end
			if end < len(text) && text[end] == ':' && (end+1 == len(text) || text[end+1] != ':') {
				kind = mixKeyword
				index++
			}
			tokens = append(tokens, mixToken{kind: kind, text: name})
		default:
			tokens = append(tokens, mixToken{kind: mixPunctuation, text: string(character)})
			index++
		}
	}
	return tokens
}

// mixQuoted reads a quoted string or heredoc from the quote at start. plain is
// false when it interpolates, so its value depends on code.
func mixQuoted(text string, start int) (string, bool, int) {
	delimiter := text[start : start+1]
	if heredoc := strings.Repeat(delimiter, 3); strings.HasPrefix(text[start:], heredoc) {
		delimiter = heredoc
	}
	var value strings.Builder
	plain := true
	index := start + len(delimiter)
	for index < len(text) {
		switch {
		case strings.HasPrefix(text[index:], delimiter):
			return value.String(), plain, index + len(delimiter)
		case text[index] == '\\' && index+1 < len(text):
			value.WriteByte(text[index+1])
			index += 2
		case strings.HasPrefix(text[index:], "#{"):
			plain = false
			index = mixInterpolationEnd(text, index+2)
		default:
			value.WriteByte(text[index])
			index++
		}
	}
	return value.String(), false, index
}

// mixInterpolationEnd skips the code inside #{ }. Quotes in it are skipped as
// flat strings, which keeps the scan linear on hostile input.
func mixInterpolationEnd(text string, index int) int {
	depth := 1
	var quote byte
	for ; index < len(text); index++ {
		character := text[index]
		switch {
		case quote != 0 && character == '\\':
			index++
		case quote != 0 && character == quote:
			quote = 0
		case quote != 0:
		case character == '"' || character == '\'':
			quote = character
		case character == '{':
			depth++
		case character == '}':
			depth--
			if depth == 0 {
				return index + 1
			}
		}
	}
	return len(text)
}

func mixSigilEnd(text string, start int) int {
	index := start + 1
	for index < len(text) && isMixNameByte(text[index]) {
		index++
	}
	if index >= len(text) {
		return len(text)
	}
	open := text[index : index+1]
	closing := open
	switch open {
	case "(":
		closing = ")"
	case "[":
		closing = "]"
	case "{":
		closing = "}"
	case "<":
		closing = ">"
	case "\"", "'":
		if heredoc := strings.Repeat(open, 3); strings.HasPrefix(text[index:], heredoc) {
			open, closing = heredoc, heredoc
		}
	case "/", "|":
	default:
		return index
	}
	for index += len(open); index < len(text); index++ {
		if text[index] == '\\' {
			index++
			continue
		}
		if strings.HasPrefix(text[index:], closing) {
			return index + len(closing)
		}
	}
	return len(text)
}
