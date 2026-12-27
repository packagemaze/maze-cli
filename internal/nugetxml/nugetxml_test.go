package nugetxml

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestParseReadsTheEncodingsVisualStudioWrites(t *testing.T) {
	document := func(encoding string) string {
		return `<?xml version="1.0" encoding="` + encoding + `"?><package xmlns="urn:x"><metadata><id>Zażółć</id></metadata></package>`
	}
	wide := func(order binary.AppendByteOrder, bom string) []byte {
		content := []byte(bom)
		for _, unit := range utf16.Encode([]rune(document("utf-16"))) {
			content = order.AppendUint16(content, unit)
		}
		return content
	}
	for name, content := range map[string][]byte{
		"UTF-8":           []byte(document("utf-8")),
		"UTF-8 with BOM":  []byte("\xEF\xBB\xBF" + document("utf-8")),
		"UTF-16 little":   wide(binary.LittleEndian, "\xFF\xFE"),
		"UTF-16 big":      wide(binary.BigEndian, "\xFE\xFF"),
		"no declaration":  []byte(`<package><metadata><id>Zażółć</id></metadata></package>`),
		"leading comment": []byte(`<!-- c --><package><metadata><id>Zażółć</id></metadata></package>`),
	} {
		root, err := Parse(content)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := root.Child("metadata").Child("id"); got == nil || got.Text != "Zażółć" {
			t.Fatalf("%s: id = %#v", name, got)
		}
	}
}

func TestParseRefusesBrokenDocuments(t *testing.T) {
	for name, content := range map[string]string{
		"empty":          "",
		"text":           "not xml",
		"unclosed":       "<a><b></a>",
		"two roots":      "<a/><b/>",
		"other encoding": `<?xml version="1.0" encoding="koi8-r"?><a/>`,
		"too deep":       strings.Repeat("<a>", 1000) + strings.Repeat("</a>", 1000),
	} {
		if root, err := Parse([]byte(content)); err == nil {
			t.Fatalf("%s: parsed as %#v", name, root)
		}
	}
}
