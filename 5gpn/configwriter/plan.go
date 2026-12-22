package configwriter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Operation is sealed: callers cannot introduce generic patches or paths.
type Operation interface{ configOperation() }
type Import struct{ Nodes []byte } // normalized plain YAML: proxies: [...]
type Update struct {
	Name string
	Node []byte
} // full single node mapping
type Delete struct{ Name string }
type SetFallback struct{ Group string } // historical spelling; concrete leaf only
func (Import) configOperation()         {}
func (Update) configOperation()         {}
func (Delete) configOperation()         {}
func (SetFallback) configOperation()    {}

// Plan retains bytes privately; callers get copies. It is schema-only, not a
// semantic verdict, durable commit, or runtime-apply result.
type Plan struct {
	baseline, candidate []byte
	op                  Operation
	binding             Binding
}

func (p *Plan) Candidate() []byte { return append([]byte(nil), p.candidate...) }
func (p *Plan) Binding() Binding  { return p.binding }

// Revisions preserves the existing public node (64 hex) and fallback (32 hex)
// formats. Internal baseline/candidate bindings always use the full digest.
func Revisions(raw []byte) (nodes, fallback string) { h := digest(raw); return h, h[:32] }
func digest(raw []byte) string                      { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }

// Prepare constructs the candidate itself, then independently verifies its
// operation-specific delta after serialization. It performs no I/O and does
// not interpret paths, URLs, credentials, provider options or proxy protocols.
func Prepare(baseline []byte, expectedRevision string, operation Operation) (*Plan, error) {
	if len(baseline) > MaxConfigBytes {
		return nil, fmt.Errorf("baseline exceeds config limit")
	}
	op, err := copyOperation(operation)
	if err != nil {
		return nil, err
	}
	want, _ := Revisions(baseline)
	if _, ok := op.(SetFallback); ok {
		_, want = Revisions(baseline)
	}
	if expectedRevision != want {
		return nil, fmt.Errorf("revision conflict")
	}
	doc, err := parse(baseline, MaxConfigBytes)
	if err != nil {
		return nil, err
	}
	if err = transform(doc, op); err != nil {
		return nil, err
	}
	candidate, err := encode(doc)
	if err != nil {
		return nil, err
	}
	if err = VerifyDelta(baseline, candidate, op); err != nil {
		return nil, err
	}
	operationBytes, err := operationBytes(op)
	if err != nil {
		return nil, err
	}
	return &Plan{baseline: append([]byte(nil), baseline...), candidate: candidate, op: op, binding: Binding{Baseline: digest(baseline), Candidate: digest(candidate), Operation: digest(operationBytes), Policy: Policy}}, nil
}

func copyOperation(op Operation) (Operation, error) {
	switch o := op.(type) {
	case Import:
		if len(o.Nodes) > MaxNodeBytes {
			return nil, fmt.Errorf("import payload exceeds node limit")
		}
		o.Nodes = append([]byte(nil), o.Nodes...)
		return o, nil
	case Update:
		if len(o.Node) > MaxNodeBytes {
			return nil, fmt.Errorf("update payload exceeds node limit")
		}
		o.Node = append([]byte(nil), o.Node...)
		return o, nil
	case Delete:
		return o, nil
	case SetFallback:
		return o, nil
	default:
		return nil, fmt.Errorf("unsupported operation")
	}
}

// VerifyDelta rejects any tree difference outside the exact root-constructed
// operation, even when a validator approves a supplied whole candidate.
func VerifyDelta(baseline, candidate []byte, operation Operation) error {
	expected, err := parse(baseline, MaxConfigBytes)
	if err != nil {
		return err
	}
	if err = transform(expected, operation); err != nil {
		return err
	}
	actual, err := parse(candidate, MaxConfigBytes)
	if err != nil {
		return err
	}
	if !equal(expected, actual) {
		return fmt.Errorf("candidate violates exact operation delta")
	}
	return nil
}

func validName(s string) bool {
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
func reserved(s string) bool {
	switch s {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "GLOBAL", "COMPATIBLE":
		return true
	}
	return false
}
func nodeName(n *yaml.Node) (string, error) {
	s, err := text(value(n, "name"))
	if err != nil || !validName(s) || reserved(s) {
		return "", fmt.Errorf("invalid or reserved node name")
	}
	return s, nil
}

func nodeType(n *yaml.Node) (string, error) {
	s, err := text(value(n, "type"))
	if err != nil || s == "" {
		return "", fmt.Errorf("node type required")
	}
	return s, nil
}

// This is structural policy, NOT an adapter constructor or a protocol-field
// allowlist. Unknown nested fields survive intact. Full dialect semantics,
// environment dependencies and provider catalogs remain a worker gate.
func checkNode(n *yaml.Node) error {
	if n == nil || n.Kind != yaml.MappingNode {
		return fmt.Errorf("node mapping required")
	}
	if _, err := nodeName(n); err != nil {
		return err
	}
	typ, err := nodeType(n)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "openvpn", "tailscale", "wireguard", "zerotier":
		return fmt.Errorf("prohibited virtual-network type")
	}
	if mux := value(n, "smux"); mux != nil {
		if protocol := value(mux, "protocol"); protocol != nil && strings.EqualFold(strings.TrimSpace(protocol.Value), "h2mux") {
			return fmt.Errorf("unsupported mux protocol")
		}
	}
	return nil
}

func transform(doc *yaml.Node, op Operation) error {
	root := doc.Content[0]
	proxies := value(root, "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return fmt.Errorf("explicit proxies sequence required")
	}
	if len(proxies.Content) > MaxStaticNodes {
		return fmt.Errorf("too many static nodes")
	}
	if o, ok := op.(SetFallback); ok {
		return fallback(root, o.Group)
	}
	groups := value(root, "proxy-groups")
	if groups == nil || groups.Kind != yaml.SequenceNode {
		return fmt.Errorf("explicit proxy-groups sequence required")
	}
	names := map[string]bool{}
	index := -1
	requested := ""
	switch o := op.(type) {
	case Update:
		requested = o.Name
	case Delete:
		requested = o.Name
	case Import:
	default:
		return fmt.Errorf("unsupported operation")
	}
	for i, n := range proxies.Content {
		name, err := nodeName(n)
		if err != nil {
			return err
		}
		if names[name] {
			return fmt.Errorf("duplicate node name")
		}
		names[name] = true
		if name == requested {
			index = i
		}
	}
	var members *yaml.Node
	for _, g := range groups.Content {
		name, err := text(value(g, "name"))
		if err != nil || !validName(name) || names[name] {
			return fmt.Errorf("invalid or conflicting group name")
		}
		names[name] = true
		if name == "Proxies" {
			typ, err := text(value(g, "type"))
			if err != nil || typ != "select" {
				return fmt.Errorf("Proxies must be a selector")
			}
			members = value(g, "proxies")
		}
	}
	if members == nil || members.Kind != yaml.SequenceNode {
		return fmt.Errorf("explicit Proxies.proxies sequence required")
	}
	for _, m := range members.Content {
		if _, err := text(m); err != nil {
			return err
		}
	}
	switch o := op.(type) {
	case Import:
		payload, err := parse(o.Nodes, MaxNodeBytes)
		if err != nil {
			return err
		}
		wrapper := payload.Content[0]
		if len(wrapper.Content) != 2 || wrapper.Content[0].Value != "proxies" {
			return fmt.Errorf("import wrapper must contain only proxies")
		}
		items := value(wrapper, "proxies")
		if items == nil || items.Kind != yaml.SequenceNode || len(items.Content) == 0 || len(proxies.Content)+len(items.Content) > MaxStaticNodes {
			return fmt.Errorf("invalid import node count")
		}
		for _, n := range items.Content {
			if err := checkNode(n); err != nil {
				return err
			}
			name, _ := nodeName(n)
			if names[name] {
				return fmt.Errorf("name conflict")
			}
			names[name] = true
			for _, m := range members.Content {
				if m.Value == name {
					return fmt.Errorf("existing selector member conflicts with import")
				}
			}
			proxies.Content = append(proxies.Content, n)
			members.Content = append(members.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name})
		}
	case Update:
		if !validName(o.Name) || index < 0 {
			return fmt.Errorf("node not found")
		}
		payload, err := parse(o.Node, MaxNodeBytes)
		if err != nil {
			return err
		}
		n := payload.Content[0]
		if err := checkNode(n); err != nil {
			return err
		}
		name, _ := nodeName(n)
		if name != o.Name {
			return fmt.Errorf("update cannot rename a node")
		}
		proxies.Content[index] = n
	case Delete:
		if !validName(o.Name) || index < 0 {
			return fmt.Errorf("node not found")
		}
		proxies.Content = append(proxies.Content[:index], proxies.Content[index+1:]...)
		kept := members.Content[:0]
		for _, m := range members.Content {
			if m.Value != o.Name {
				kept = append(kept, m)
			}
		}
		members.Content = kept
		// Conservative: an opaque surviving scalar containing the deleted name
		// blocks deletion pending semantic reference review, never strips that data.
		if mentions(root, o.Name) {
			return fmt.Errorf("possible surviving node reference; semantic review required")
		}
	}
	return nil
}
func mentions(n *yaml.Node, name string) bool {
	if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, name) {
		return true
	}
	for _, c := range n.Content {
		if mentions(c, name) {
			return true
		}
	}
	return false
}

func fallback(root *yaml.Node, target string) error {
	if !validName(target) || reserved(target) || strings.Contains(target, ",") {
		return fmt.Errorf("fallback target must be one concrete leaf name")
	}
	// This pure layer can prove static leaves only. Provider-only availability is
	// explicitly blocked until an independently verified catalog is bound.
	proxies := value(root, "proxies")
	groups := value(root, "proxy-groups")
	found := false
	if groups != nil {
		if groups.Kind != yaml.SequenceNode {
			return fmt.Errorf("invalid groups")
		}
		for _, g := range groups.Content {
			n, _ := text(value(g, "name"))
			if n == target {
				return fmt.Errorf("fallback groups are prohibited")
			}
		}
	}
	if proxies != nil {
		if proxies.Kind != yaml.SequenceNode {
			return fmt.Errorf("invalid proxies")
		}
		seen := map[string]bool{}
		for _, n := range proxies.Content {
			name, err := nodeName(n)
			if err != nil || seen[name] {
				return fmt.Errorf("invalid static node names")
			}
			seen[name] = true
			if name == target {
				typ, err := nodeType(n)
				if err != nil {
					return err
				}
				switch typ {
				case "ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2", "tuic", "shadowquic", "gost-relay", "ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel", "wireguard", "openvpn", "tailscale", "zerotier":
					found = true
				default:
					return fmt.Errorf("not a proven concrete leaf type")
				}
			}
		}
	}
	if !found {
		return fmt.Errorf("no verified static leaf; provider catalog gate unavailable")
	}
	rules := value(root, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return fmt.Errorf("rules sequence required")
	}
	last := -1
	for i, r := range rules.Content {
		s, err := text(r)
		if err != nil {
			return err
		}
		parts := strings.Split(s, ",")
		if strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
			if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
				return fmt.Errorf("invalid MATCH rule")
			}
			last = i
		}
	}
	if last < 0 {
		return fmt.Errorf("terminal MATCH required")
	}
	r := rules.Content[last]
	parts := strings.Split(r.Value, ",")
	parts[1] = target
	r.Value = strings.Join(parts, ",")
	return nil
}
