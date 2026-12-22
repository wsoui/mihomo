package configvalidator

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// checkReferences never initializes a provider, reads a path, parses a key, or
// resolves a hostname. It checks named references and the static dependency
// graph, plus ordered membership from exact pinned provider evidence only;
// dynamic membership and protocol/rule payload semantics are NOT certified.
func checkReferences(ctx context.Context, raw []byte) error {
	return checkReferencesAssets(ctx, raw, nil)
}

func checkReferencesAssets(ctx context.Context, raw []byte, assets *VerifiedAssets) error {
	return checkReferencesCoverage(ctx, raw, assets, nil)
}

func checkReferencesCoverage(ctx context.Context, raw []byte, assets *VerifiedAssets, coverage *membershipCoverage) (err error) {
	var observed membershipCoverage
	if coverage != nil {
		*coverage = membershipCoverage{}
		defer func() {
			if err == nil {
				*coverage = observed
			}
		}()
	}
	if assets != nil && digest(raw) != assets.binding.Candidate {
		return errors.New("asset candidate binding mismatch")
	}
	doc, e := parse(raw, MaxConfigBytes)
	if e != nil {
		return e
	}
	root := doc.Content[0]
	proxies, groups := field(root, "proxies"), field(root, "proxy-groups")
	if proxies == nil || proxies.Kind != yaml.SequenceNode || len(proxies.Content) > MaxStaticNodes || groups == nil || groups.Kind != yaml.SequenceNode {
		return errors.New("static proxy/group sequences required")
	}
	// Preflight before group schema/membership decoding or named-map collection.
	// This is cumulative with provider catalog collection and membership fanout;
	// the earlier syntax parse retains its independent global byte/tree bounds.
	var membershipWork groupMembershipWork
	if e = preflightMembershipTree(ctx, groups, 0, &membershipWork); e != nil {
		return e
	}
	if e = preflightMembershipTree(ctx, proxies, 0, &membershipWork); e != nil {
		return e
	}
	providers, e := collectMembershipProviders(ctx, field(root, "proxy-providers"), &membershipWork)
	if e != nil {
		return e
	}
	if e = checkGroupOptions(ctx, groups); e != nil {
		return e
	}
	if e = checkRuleProviderOptions(ctx, root, nil); e != nil {
		return e
	}
	named := map[string]bool{}
	static := map[string]bool{}
	groupNames := map[string]bool{}
	graph := map[string][]string{}
	for _, s := range []string{"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"} {
		named[s] = true
	}
	collect := func(seq *yaml.Node, isGroup bool) error {
		for _, n := range seq.Content {
			if e := ctx.Err(); e != nil {
				return e
			}
			name, e := scalar(field(n, "name"))
			if e != nil || !nameOK(name) {
				return errors.New("invalid proxy/group name")
			}
			// GLOBAL may be explicitly defined as a group in this pinned dialect.
			if named[name] && !(isGroup && name == "GLOBAL" && !groupNames[name]) {
				return errors.New("duplicate/reserved proxy/group name")
			}
			named[name] = true
			if isGroup {
				groupNames[name] = true
			} else {
				static[name] = true
			}
		}
		return nil
	}
	if e = collect(proxies, false); e != nil {
		return e
	}
	if e = collect(groups, true); e != nil {
		return e
	}
	if assets != nil {
		for name := range assets.leaves {
			if e := membershipWork.spend(ctx, 1); e != nil {
				return e
			}
			if named[name] {
				return errors.New("ambiguous provider leaf name")
			}
			named[name] = true
		}
	}
	// Finite membership plan is an additional necessary check only. Regex/type
	// filters, live provider changes and runtime selection remain uncertified.
	if e = checkGroupMembershipsCoverage(ctx, groups, static, groupNames, providers, assets, &membershipWork, &observed); e != nil {
		return e
	}
	refs := 0
	edge := func(from, to string) error {
		refs++
		if refs > MaxTreeNodes {
			return errors.New("reference graph compatibility budget exceeded")
		}
		if !named[to] {
			return errors.New("proxy reference not found")
		}
		graph[from] = append(graph[from], to)
		return nil
	}
	stringList := func(n *yaml.Node) ([]string, error) {
		if n == nil {
			return nil, nil
		}
		if n.Kind != yaml.SequenceNode {
			return nil, errors.New("reference sequence required")
		}
		var out []string
		for _, v := range n.Content {
			s, e := scalar(v)
			if e != nil || !nameOK(s) {
				return nil, errors.New("invalid reference")
			}
			out = append(out, s)
		}
		return out, nil
	}
	boolean := func(n *yaml.Node) (bool, error) {
		if n == nil {
			return false, nil
		}
		if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
			return false, errors.New("boolean flag required")
		}
		return strings.EqualFold(n.Value, "true"), nil
	}
	for _, n := range proxies.Content {
		name, _ := scalar(field(n, "name"))
		if d := field(n, "dialer-proxy"); d != nil {
			s, e := scalar(d)
			if e != nil {
				return e
			}
			if s != "" {
				if e = edge(name, s); e != nil {
					return e
				}
			}
		}
	}
	for _, n := range groups.Content {
		if e = ctx.Err(); e != nil {
			return e
		}
		name, _ := scalar(field(n, "name"))
		typ, e := scalar(field(n, "type"))
		if e != nil {
			return e
		}
		switch typ {
		case "select", "url-test", "fallback", "load-balance":
		default:
			return errors.New("unsupported group type")
		}
		members, e := stringList(field(n, "proxies"))
		if e != nil {
			return e
		}
		use, e := stringList(field(n, "use"))
		if e != nil {
			return e
		}
		all, e := boolean(field(n, "include-all"))
		if e != nil {
			return e
		}
		allStatic, e := boolean(field(n, "include-all-proxies"))
		if e != nil {
			return e
		}
		allProviders, e := boolean(field(n, "include-all-providers"))
		if e != nil {
			return e
		}
		if len(members) > 0 && providers[name] {
			return errors.New("group/provider name collision")
		}
		for _, s := range members {
			if e = edge(name, s); e != nil {
				return e
			}
		}
		if all || allStatic {
			for s := range static {
				if e = edge(name, s); e != nil {
					return e
				}
			}
		}
		// include-all-providers replaces, rather than appends to, explicit use.
		if !(all || allProviders) {
			for _, s := range use {
				if !providers[s] {
					return errors.New("proxy provider reference not found")
				}
			}
		}
		fallback := "COMPATIBLE"
		if v := field(n, "empty-fallback"); v != nil {
			fallback, e = scalar(v)
			if e != nil {
				return e
			}
			if fallback == "" {
				fallback = "COMPATIBLE"
			}
		}
		if !named[fallback] || groupNames[fallback] || (assets != nil && assets.leaves[fallback] != "") {
			return errors.New("empty-fallback must name a static/builtin leaf")
		}
		if e = edge(name, fallback); e != nil {
			return e
		}
	}
	// Iterative tri-colour DFS detects both group cycles and cross-boundary
	// dialer/group cycles, without recursion proportional to hostile graph size.
	colours := map[string]uint8{}
	type visit struct {
		name string
		next int
	}
	for name := range named {
		if colours[name] != 0 {
			continue
		}
		stack := []visit{{name, 0}}
		colours[name] = 1
		for len(stack) > 0 {
			if e = ctx.Err(); e != nil {
				return e
			}
			top := &stack[len(stack)-1]
			edges := graph[top.name]
			if top.next == len(edges) {
				colours[top.name] = 2
				stack = stack[:len(stack)-1]
				continue
			}
			child := edges[top.next]
			top.next++
			if colours[child] == 1 {
				return errors.New("proxy/group dependency cycle")
			}
			if colours[child] == 0 {
				colours[child] = 1
				stack = append(stack, visit{child, 0})
			}
		}
	}
	ruleProviders := map[string]bool{}
	if n := field(root, "rule-providers"); n != nil {
		if n.Kind != yaml.MappingNode {
			return errors.New("rule provider mapping required")
		}
		for i := 0; i < len(n.Content); i += 2 {
			ruleProviders[n.Content[i].Value] = true
		}
	}
	subs := map[string]*yaml.Node{}
	if n := field(root, "sub-rules"); n != nil {
		if n.Kind != yaml.MappingNode {
			return errors.New("sub-rules mapping required")
		}
		for i := 0; i < len(n.Content); i += 2 {
			subs[n.Content[i].Value] = n.Content[i+1]
		}
	}
	subGraph := map[string][]string{}
	ruleBudget := MaxTreeNodes
	ruleCompileWork := newRuleWork()
	checkRules := func(owner string, seq *yaml.Node) error {
		if seq == nil {
			return nil
		}
		if seq.Kind != yaml.SequenceNode {
			return errors.New("rule sequence required")
		}
		for _, n := range seq.Content {
			s, e := scalar(n)
			if e != nil {
				return e
			}
			var assetCheck func(string, string) error
			if assets != nil {
				assetCheck = assets.checkGeo
			}
			e = walkRulePayload(ctx, s, true, false, named, ruleProviders, func(target string) error {
				if subs[target] == nil {
					return errors.New("sub-rule reference not found")
				}
				if owner != "" {
					subGraph[owner] = append(subGraph[owner], target)
				}
				return nil
			}, &ruleBudget, assetCheck, ruleCompileWork)
			if e != nil {
				return e
			}
		}
		return nil
	}
	if e = checkRules("", field(root, "rules")); e != nil {
		return e
	}
	for name, seq := range subs {
		if e = checkRules(name, seq); e != nil {
			return fmt.Errorf("sub-rules: %w", e)
		}
	}
	colours = map[string]uint8{}
	for name := range subs {
		if colours[name] != 0 {
			continue
		}
		stack := []visit{{name, 0}}
		colours[name] = 1
		for len(stack) > 0 {
			if e = ctx.Err(); e != nil {
				return e
			}
			top := &stack[len(stack)-1]
			edges := subGraph[top.name]
			if top.next == len(edges) {
				colours[top.name] = 2
				stack = stack[:len(stack)-1]
				continue
			}
			child := edges[top.next]
			top.next++
			if colours[child] == 1 {
				return errors.New("sub-rule dependency cycle")
			}
			if colours[child] == 0 {
				colours[child] = 1
				stack = append(stack, visit{child, 0})
			}
		}
	}
	return ctx.Err()
}
