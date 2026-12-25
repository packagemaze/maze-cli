package doctor

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const maxErlangDepth = 32

var errErlangTerm = errors.New("not a plain Erlang term")

type erlangAtom string

type erlangTuple []any

// parseErlangTerms reads a file of Erlang terms, each ended by a dot, which is
// what rebar.config holds. Tuples become erlangTuple, lists []any, maps
// map[string]any, atoms erlangAtom, and strings and binaries string; numbers
// become nil. It evaluates nothing, and fails on anything that is not a term.
func parseErlangTerms(text string) ([]any, error) {
	parser := erlangParser{text: text}
	var terms []any
	for {
		parser.space()
		if parser.index >= len(text) {
			return terms, nil
		}
		term, err := parser.term(0)
		if err != nil {
			return nil, err
		}
		if !parser.take(".") {
			return nil, errErlangTerm
		}
		terms = append(terms, term)
	}
}

type erlangParser struct {
	text  string
	index int
}

func (p *erlangParser) space() {
	for p.index < len(p.text) {
		switch p.text[p.index] {
		case ' ', '\t', '\r', '\n', '\f', '\v':
			p.index++
		case '%':
			for p.index < len(p.text) && p.text[p.index] != '\n' {
				p.index++
			}
		default:
			return
		}
	}
}

func (p *erlangParser) take(token string) bool {
	p.space()
	if !strings.HasPrefix(p.text[p.index:], token) {
		return false
	}
	p.index += len(token)
	return true
}

func (p *erlangParser) term(depth int) (any, error) {
	if depth > maxErlangDepth {
		return nil, errErlangTerm
	}
	p.space()
	if p.index >= len(p.text) {
		return nil, errErlangTerm
	}
	character := p.text[p.index]
	switch {
	case p.take("#{"):
		return p.mapping(depth)
	case p.take("<<"):
		return p.binary()
	case p.take("{"):
		items, err := p.items("}", depth)
		return erlangTuple(items), err
	case p.take("["):
		return p.items("]", depth)
	case character == '"':
		return p.strings()
	case character == '\'':
		value, err := p.quoted('\'')
		return erlangAtom(value), err
	case character == '$' && p.index+1 < len(p.text):
		p.index++
		if p.text[p.index] == '\\' {
			p.index++
		}
		if p.index >= len(p.text) {
			return nil, errErlangTerm
		}
		_, width := utf8.DecodeRuneInString(p.text[p.index:])
		p.index += width
		return nil, nil
	case character == '-' || character == '+' || character >= '0' && character <= '9':
		p.index++
		for p.index < len(p.text) && (isMixNameByte(p.text[p.index]) || p.text[p.index] == '#' || p.text[p.index] == '.' && p.index+1 < len(p.text) && p.text[p.index+1] >= '0' && p.text[p.index+1] <= '9') {
			p.index++
		}
		return nil, nil
	case character >= 'a' && character <= 'z':
		start := p.index
		for p.index < len(p.text) && (isMixNameByte(p.text[p.index]) || p.text[p.index] == '@') {
			p.index++
		}
		return erlangAtom(p.text[start:p.index]), nil
	default:
		return nil, errErlangTerm
	}
}

func (p *erlangParser) items(closing string, depth int) ([]any, error) {
	items := []any{}
	if p.take(closing) {
		return items, nil
	}
	for {
		item, err := p.term(depth + 1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if p.take(closing) {
			return items, nil
		}
		if !p.take(",") {
			return nil, errErlangTerm
		}
	}
}

func (p *erlangParser) mapping(depth int) (any, error) {
	mapping := map[string]any{}
	if p.take("}") {
		return mapping, nil
	}
	for {
		key, err := p.term(depth + 1)
		if err != nil {
			return nil, err
		}
		if !p.take("=>") {
			return nil, errErlangTerm
		}
		value, err := p.term(depth + 1)
		if err != nil {
			return nil, err
		}
		if name, ok := key.(erlangAtom); ok {
			mapping[string(name)] = value
		}
		if p.take("}") {
			return mapping, nil
		}
		if !p.take(",") {
			return nil, errErlangTerm
		}
	}
}

// binary reads a binary of text segments, such as <<"text">>, <<"text"/utf8>>,
// or <<"line 1\n", "line 2\n">>; other binaries are not text a setting could
// hold, so they fail.
func (p *erlangParser) binary() (any, error) {
	if p.take(">>") {
		return "", nil
	}
	var value strings.Builder
	for {
		p.space()
		if p.index >= len(p.text) || p.text[p.index] != '"' {
			return nil, errErlangTerm
		}
		segment, err := p.strings()
		if err != nil {
			return nil, err
		}
		value.WriteString(segment)
		p.take("/utf8")
		if p.take(">>") {
			return value.String(), nil
		}
		if !p.take(",") {
			return nil, errErlangTerm
		}
	}
}

// strings reads one string literal and any that follow it, which Erlang joins.
func (p *erlangParser) strings() (string, error) {
	var value strings.Builder
	for p.index < len(p.text) && p.text[p.index] == '"' {
		part, err := p.quoted('"')
		if err != nil {
			return "", err
		}
		value.WriteString(part)
		p.space()
	}
	return value.String(), nil
}

func (p *erlangParser) quoted(quote byte) (string, error) {
	var value strings.Builder
	for p.index++; p.index < len(p.text); p.index++ {
		switch character := p.text[p.index]; {
		case character == quote:
			p.index++
			return value.String(), nil
		case character == '\\' && p.index+1 < len(p.text):
			p.index++
			switch p.text[p.index] {
			case 'n':
				value.WriteByte('\n')
			case 't':
				value.WriteByte('\t')
			case 'r':
				value.WriteByte('\r')
			default:
				value.WriteByte(p.text[p.index])
			}
		default:
			value.WriteByte(character)
		}
	}
	return "", errErlangTerm
}
