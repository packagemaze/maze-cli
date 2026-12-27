// Package nugetxml reads the XML files .NET package tools write: NuGet.Config,
// MSBuild project files, solution files, and the .nuspec inside a package.
package nugetxml

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
)

const maxDepth = 256

// Node is one element. Namespaces are dropped: the tools accept these files
// with several namespaces, or none.
type Node struct {
	Name       string
	Attributes map[string]string
	Children   []*Node
	Text       string
}

// Child returns the first child element called name.
func (n *Node) Child(name string) *Node {
	if n == nil {
		return nil
	}
	for _, child := range n.Children {
		if child.Name == name {
			return child
		}
	}
	return nil
}

// Walk visits n and every element below it in document order.
func (n *Node) Walk(visit func(*Node)) {
	if n == nil {
		return
	}
	visit(n)
	for _, child := range n.Children {
		child.Walk(visit)
	}
}

// Parse returns the document's root element. Visual Studio may save these files
// as UTF-16, which encoding/xml does not read, so they are converted first.
func Parse(content []byte) (*Node, error) {
	decoder := xml.NewDecoder(bytes.NewReader(toUTF8(content)))
	decoder.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "utf-16", "us-ascii":
			return input, nil
		default:
			return nil, errors.New("unsupported encoding")
		}
	}
	var root *Node
	var open []*Node
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch typed := token.(type) {
		case xml.StartElement:
			if len(open) >= maxDepth {
				return nil, errors.New("elements are nested too deeply")
			}
			node := &Node{Name: typed.Name.Local, Attributes: map[string]string{}}
			for _, attribute := range typed.Attr {
				node.Attributes[attribute.Name.Local] = attribute.Value
			}
			switch {
			case len(open) > 0:
				parent := open[len(open)-1]
				parent.Children = append(parent.Children, node)
			case root != nil:
				return nil, errors.New("more than one root element")
			default:
				root = node
			}
			open = append(open, node)
		case xml.EndElement:
			open = open[:len(open)-1]
		case xml.CharData:
			if len(open) > 0 {
				open[len(open)-1].Text += string(typed)
			}
		}
	}
	if root == nil {
		return nil, errors.New("no root element")
	}
	return root, nil
}

func toUTF8(content []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(content, []byte{0xEF, 0xBB, 0xBF}):
		return content[3:]
	case bytes.HasPrefix(content, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(content, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return content
	}
	content = content[2:]
	units := make([]uint16, 0, len(content)/2)
	for ; len(content) >= 2; content = content[2:] {
		units = append(units, order.Uint16(content))
	}
	return []byte(string(utf16.Decode(units)))
}
