package configvalidator

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"unicode"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"gopkg.in/yaml.v3"
)

// Independently decode the exact bytes hashed by the root planner. The worker
// does not trust a kind/hash asserted without its payload, nor import the root
// transformation as its proof. Unknown/duplicate/case-variant controls fail.
type operationEnvelope struct {
	Kind    string
	Payload struct {
		Nodes []byte `json:",omitempty"`
		Name  string `json:",omitempty"`
		Node  []byte `json:",omitempty"`
		Group string `json:",omitempty"`
	}
}

func field(n *yaml.Node, key string) *yaml.Node {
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
func scalar(n *yaml.Node) (string, error) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", errors.New("string required")
	}
	return n.Value, nil
}
func nameOK(s string) bool {
	if s == "" || len(s) > MaxNameBytes || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func sameTree(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameTree(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}
func staticLeaf(typ string) bool {
	switch typ {
	case "ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2", "tuic", "shadowquic", "gost-relay", "ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel", "wireguard", "openvpn", "tailscale", "zerotier":
		return true
	}
	return false
}
func prohibitedNewType(typ string) bool {
	switch typ {
	case "wireguard", "openvpn", "tailscale", "zerotier":
		return true
	}
	return false
}
func reservedName(s string) bool {
	switch s {
	case "DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL":
		return true
	}
	return false
}

// checkBoundOperation constructs an independent expected syntax tree and proves
// the candidate differs only by this exact typed operation. Semantic schema
// validation of changed protocols remains separate; this cannot grant approval.
func checkBoundOperation(ctx context.Context, r Request) ([]*yaml.Node, error) {
	return checkBoundOperationAssets(ctx, r, nil)
}

func checkBoundOperationAssets(ctx context.Context, r Request, assets *VerifiedAssets) ([]*yaml.Node, error) {
	if assets != nil && !assets.matches(r) {
		return nil, errors.New("asset transaction binding mismatch")
	}
	fail := errors.New("operation payload/delta mismatch")
	var op operationEnvelope
	if len(r.Operation) > MaxFrame || wire.Decode(r.Operation, &op) != nil {
		return nil, fail
	}
	old, e := parse(r.Baseline, MaxConfigBytes)
	if e != nil {
		return nil, e
	}
	next, e := parse(r.Candidate, MaxConfigBytes)
	if e != nil {
		return nil, e
	}
	root := old.Content[0]
	// The read-only whole-config operation is a closed, byte-exact no-op. It
	// must not borrow mutation baseline trust or skip option checks on existing
	// nodes: return every static node for the caller's independent option gate.
	// This only proves operation admission, never full semantic compatibility.
	if op.Kind == "config.validate" {
		if !bytes.Equal(r.Operation, []byte(`{"Kind":"config.validate","Payload":{}}`)) || !bytes.Equal(r.Baseline, r.Candidate) {
			return nil, fail
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		proxies := field(root, "proxies")
		if proxies == nil {
			return nil, nil
		}
		if proxies.Kind != yaml.SequenceNode || len(proxies.Content) > MaxStaticNodes {
			return nil, fail
		}
		return proxies.Content, nil
	}
	proxies, groups := field(root, "proxies"), field(root, "proxy-groups")
	if proxies == nil || proxies.Kind != yaml.SequenceNode || len(proxies.Content) > MaxStaticNodes || groups == nil || groups.Kind != yaml.SequenceNode {
		return nil, fail
	}
	names := map[string]bool{}
	indexes := map[string]int{}
	for i, n := range proxies.Content {
		name, e := scalar(field(n, "name"))
		if e != nil || !nameOK(name) || names[name] || reservedName(name) {
			return nil, fail
		}
		names[name] = true
		indexes[name] = i
	}
	var members *yaml.Node
	for _, g := range groups.Content {
		name, e := scalar(field(g, "name"))
		if e != nil || !nameOK(name) || names[name] {
			return nil, fail
		}
		names[name] = true
		if name == "Proxies" {
			typ, e := scalar(field(g, "type"))
			if e != nil || typ != "select" {
				return nil, fail
			}
			members = field(g, "proxies")
		}
	}
	if members == nil || members.Kind != yaml.SequenceNode {
		return nil, fail
	}
	for _, m := range members.Content {
		if _, e := scalar(m); e != nil {
			return nil, fail
		}
	}
	p := op.Payload
	if len(p.Nodes) > MaxNodeBytes || len(p.Node) > MaxNodeBytes {
		return nil, fail
	}
	checkNew := func(n *yaml.Node) error {
		name, e := scalar(field(n, "name"))
		if e != nil || !nameOK(name) || reservedName(name) {
			return fail
		}
		typ, e := scalar(field(n, "type"))
		if e != nil || !staticLeaf(typ) || prohibitedNewType(typ) {
			return fail
		}
		return nil
	}
	var changed []*yaml.Node
	switch op.Kind {
	case "nodes.import":
		if len(p.Nodes) == 0 || p.Name != "" || len(p.Node) != 0 || p.Group != "" {
			return nil, fail
		}
		doc, e := parse(p.Nodes, MaxNodeBytes)
		if e != nil {
			return nil, e
		}
		wrapper := doc.Content[0]
		items := field(wrapper, "proxies")
		if len(wrapper.Content) != 2 || items == nil || items.Kind != yaml.SequenceNode || len(items.Content) == 0 || len(proxies.Content)+len(items.Content) > MaxStaticNodes {
			return nil, fail
		}
		for _, n := range items.Content {
			if e := checkNew(n); e != nil {
				return nil, e
			}
			name, _ := scalar(field(n, "name"))
			if names[name] {
				return nil, fail
			}
			names[name] = true
			for _, m := range members.Content {
				if m.Value == name {
					return nil, fail
				}
			}
			proxies.Content = append(proxies.Content, n)
			members.Content = append(members.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name})
			changed = append(changed, n)
		}
	case "nodes.update":
		i, ok := indexes[p.Name]
		if !ok || !nameOK(p.Name) || len(p.Node) == 0 || len(p.Nodes) != 0 || p.Group != "" {
			return nil, fail
		}
		doc, e := parse(p.Node, MaxNodeBytes)
		if e != nil {
			return nil, e
		}
		n := doc.Content[0]
		if e := checkNew(n); e != nil {
			return nil, e
		}
		name, _ := scalar(field(n, "name"))
		if name != p.Name {
			return nil, fail
		}
		proxies.Content[i] = n
		changed = append(changed, n)
	case "nodes.delete":
		i, ok := indexes[p.Name]
		if !ok || !nameOK(p.Name) || len(p.Node) != 0 || len(p.Nodes) != 0 || p.Group != "" {
			return nil, fail
		}
		proxies.Content = append(proxies.Content[:i], proxies.Content[i+1:]...)
		var kept []*yaml.Node
		for _, m := range members.Content {
			if m.Value != p.Name {
				kept = append(kept, m)
			}
		}
		members.Content = kept
		// This matches the planner's conservative opaque-reference policy. It does
		// not delete unknown values or claim all dialect references are understood.
		var mentions func(*yaml.Node) bool
		mentions = func(n *yaml.Node) bool {
			if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, p.Name) {
				return true
			}
			for _, c := range n.Content {
				if mentions(c) {
					return true
				}
			}
			return false
		}
		if mentions(root) {
			return nil, fail
		}
	case "fallback.set":
		if p.Name != "" || len(p.Node) != 0 || len(p.Nodes) != 0 || !nameOK(p.Group) || strings.Contains(p.Group, ",") || reservedName(p.Group) {
			return nil, fail
		}
		i, ok := indexes[p.Group]
		if !ok {
			if names[p.Group] || assets == nil || assets.leaves[p.Group] == "" {
				return nil, errors.New("independent provider catalog unavailable")
			}
		} else {
			typ, e := scalar(field(proxies.Content[i], "type"))
			if e != nil || !staticLeaf(typ) {
				return nil, fail
			}
		}
		rules := field(root, "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			return nil, fail
		}
		last := -1
		for i, n := range rules.Content {
			s, e := scalar(n)
			if e != nil {
				return nil, fail
			}
			parts := strings.Split(s, ",")
			if strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
				if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
					return nil, fail
				}
				last = i
			}
		}
		if last < 0 {
			return nil, fail
		}
		parts := strings.Split(rules.Content[last].Value, ",")
		parts[1] = p.Group
		rules.Content[last].Value = strings.Join(parts, ",")
	default:
		return nil, fail
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if !sameTree(old, next) {
		return nil, fail
	}
	return changed, nil
}
