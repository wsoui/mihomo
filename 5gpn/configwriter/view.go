package configwriter

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// NodeView deliberately retains the existing authorized full-node YAML/secret
// visibility. It must never be used as an unauthenticated/public log record.
type NodeView struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Server    any    `json:"server"`
	Port      any    `json:"port"`
	InProxies bool   `json:"in_proxies"`
	Config    string `json:"config"`
}
type NodesView struct {
	Revision string     `json:"revision"`
	Group    string     `json:"group"`
	Nodes    []NodeView `json:"nodes"`
}
type FallbackView struct {
	Revision string `json:"revision"`
	Group    string `json:"group"`
}

// ProjectNodes exposes only static nodes and selector membership, never the
// complete snapshot, protected top-level secrets or provider contents. Parsing
// remains inert syntax; scalar display conversion cannot invoke YAML hooks.
func ProjectNodes(raw []byte) (NodesView, error) {
	doc, err := parse(raw, MaxConfigBytes)
	if err != nil {
		return NodesView{}, err
	}
	root := doc.Content[0]
	proxies := value(root, "proxies")
	groups := value(root, "proxy-groups")
	if proxies != nil && (proxies.Kind != yaml.SequenceNode || len(proxies.Content) > MaxStaticNodes) {
		return NodesView{}, fmt.Errorf("invalid static proxies")
	}
	members := map[string]bool{}
	names := map[string]bool{}
	found := false
	if groups == nil || groups.Kind != yaml.SequenceNode {
		return NodesView{}, fmt.Errorf("proxy-groups sequence required")
	}
	for _, g := range groups.Content {
		name, e := text(value(g, "name"))
		if e != nil || !validName(name) || names[name] {
			return NodesView{}, fmt.Errorf("invalid or duplicate group name")
		}
		names[name] = true
		if name != "Proxies" {
			continue
		}
		found = true
		seq := value(g, "proxies")
		if seq == nil {
			continue
		}
		if seq.Kind != yaml.SequenceNode {
			return NodesView{}, fmt.Errorf("selector members must be sequence")
		}
		for _, n := range seq.Content {
			s, e := text(n)
			if e != nil {
				return NodesView{}, e
			}
			members[s] = true
		}
	}
	if !found {
		return NodesView{}, fmt.Errorf("Proxies selector required")
	}
	revision, _ := Revisions(raw)
	view := NodesView{Revision: revision, Group: "Proxies", Nodes: []NodeView{}}
	if proxies == nil {
		return view, nil
	}
	for _, n := range proxies.Content {
		name, e := nodeName(n)
		if e != nil || names[name] {
			return NodesView{}, fmt.Errorf("invalid or conflicting static node name")
		}
		names[name] = true
		typ, e := nodeType(n)
		if e != nil {
			return NodesView{}, e
		}
		server, e := displayScalar(value(n, "server"))
		if e != nil {
			return NodesView{}, e
		}
		port, e := displayScalar(value(n, "port"))
		if e != nil {
			return NodesView{}, e
		}
		config, e := encode(n)
		if e != nil {
			return NodesView{}, e
		}
		view.Nodes = append(view.Nodes, NodeView{name, typ, server, port, members[name], string(config)})
	}
	return view, nil
}

// ProjectFallback reads the last MATCH target, retaining its historical 32-hex
// public revision. Reading does not invent static/provider availability.
func ProjectFallback(raw []byte) (FallbackView, error) {
	doc, err := parse(raw, MaxConfigBytes)
	if err != nil {
		return FallbackView{}, err
	}
	rules := value(doc.Content[0], "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return FallbackView{}, fmt.Errorf("rules sequence required")
	}
	for i := len(rules.Content) - 1; i >= 0; i-- {
		s, e := text(rules.Content[i])
		if e != nil {
			return FallbackView{}, e
		}
		fields := strings.Split(s, ",")
		if !strings.EqualFold(strings.TrimSpace(fields[0]), "MATCH") {
			continue
		}
		if len(fields) < 2 || !validName(strings.TrimSpace(fields[1])) {
			return FallbackView{}, fmt.Errorf("invalid MATCH rule")
		}
		_, revision := Revisions(raw)
		return FallbackView{revision, strings.TrimSpace(fields[1])}, nil
	}
	return FallbackView{}, fmt.Errorf("terminal MATCH required")
}

func displayScalar(n *yaml.Node) (any, error) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return nil, nil
	}
	switch n.Tag {
	case "!!str":
		return n.Value, nil
	case "!!bool":
		v, e := strconv.ParseBool(strings.ToLower(n.Value))
		return v, e
	case "!!int":
		s := strings.ReplaceAll(n.Value, "_", "")
		if v, e := strconv.ParseInt(s, 0, 64); e == nil {
			return v, nil
		}
		if v, e := strconv.ParseUint(s, 0, 64); e == nil {
			return v, nil
		}
		v, e := strconv.ParseInt(s, 10, 64)
		return v, e
	case "!!float":
		v, e := strconv.ParseFloat(strings.ReplaceAll(n.Value, "_", ""), 64)
		return v, e
	case "!!timestamp":
		for _, layout := range []string{"2006-1-2T15:4:5.999999999Z07:00", "2006-1-2t15:4:5.999999999Z07:00", "2006-1-2 15:4:5.999999999", "2006-1-2"} {
			if v, e := time.Parse(layout, n.Value); e == nil {
				return v, nil
			}
		}
	}
	return nil, fmt.Errorf("unsupported scalar display value")
}
