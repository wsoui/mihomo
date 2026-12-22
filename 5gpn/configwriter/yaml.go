// Package configwriter provides inert bounded planning and an unactivated
// filesystem/broker implementation. Root never invokes runtime config parsers
// or process launchers. A successful Plan is NOT permission to save.
package configwriter

import (
	"bytes"
	"fmt"
	"io"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	MaxConfigBytes = 16 << 20
	MaxNodeBytes   = 1 << 20
	// Public operation data is base64-encoded inside closed JSON framing. Keep
	// this separate from the historical per-node payload budget.
	MaxCheckRequestFrame = 32 << 20
	MaxDepth             = 32
	MaxTreeNodes         = 100000
	MaxScalarBytes       = 1 << 20
	MaxStaticNodes       = 512
	MaxNameBytes         = 256
)

// parse accepts only one plain YAML tree. yaml.v3's syntax parser runs within
// the byte bound; depth/node/scalar budgets are checked BEFORE our recursion.
// Parser-internal allocation/CPU isolation is a separate, unimplemented gate.
func parse(raw []byte, limit int) (*yaml.Node, error) {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid YAML size or UTF-8")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid YAML syntax")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected one YAML document")
	}
	type entry struct {
		n     *yaml.Node
		depth int
	}
	stack := []entry{{&doc, 0}}
	count := 0
	for len(stack) > 0 {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		count++
		n := e.n
		if n == nil || e.depth > MaxDepth || count > MaxTreeNodes || len(n.Value) > MaxScalarBytes {
			return nil, fmt.Errorf("YAML tree budget exceeded")
		}
		if n.Anchor != "" || n.Alias != nil || n.Kind == yaml.AliasNode {
			return nil, fmt.Errorf("YAML references are unsupported")
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if n.Tag != "" || len(n.Content) != 1 {
				return nil, fmt.Errorf("invalid YAML document")
			}
		case yaml.MappingNode:
			if n.Tag != "!!map" || len(n.Content)%2 != 0 {
				return nil, fmt.Errorf("plain mapping required")
			}
			if count+len(stack)+len(n.Content) > MaxTreeNodes {
				return nil, fmt.Errorf("YAML tree budget exceeded")
			}
			keys := make(map[string]bool, len(n.Content)/2)
			for i := 0; i < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "<<" || keys[k.Value] {
					return nil, fmt.Errorf("unique string keys without merges required")
				}
				keys[k.Value] = true
			}
		case yaml.SequenceNode:
			if n.Tag != "!!seq" {
				return nil, fmt.Errorf("plain sequence required")
			}
		case yaml.ScalarNode:
			switch n.Tag {
			case "!!str", "!!bool", "!!int", "!!float", "!!null", "!!timestamp":
			default:
				return nil, fmt.Errorf("unsupported scalar tag")
			}
		default:
			return nil, fmt.Errorf("unsupported YAML kind")
		}
		// Bound the pending work as well as visited nodes.
		if count+len(stack)+len(n.Content) > MaxTreeNodes {
			return nil, fmt.Errorf("YAML tree budget exceeded")
		}
		for _, child := range n.Content {
			stack = append(stack, entry{child, e.depth + 1})
		}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("mapping root required")
	}
	return &doc, nil
}

func value(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func text(n *yaml.Node) (string, error) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", fmt.Errorf("string required")
	}
	return n.Value, nil
}
func equal(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !equal(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}
func encode(n *yaml.Node) ([]byte, error) {
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, fmt.Errorf("cannot encode YAML")
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("cannot finish YAML")
	}
	if out.Len() > MaxConfigBytes {
		return nil, fmt.Errorf("candidate exceeds config limit")
	}
	return out.Bytes(), nil
}
