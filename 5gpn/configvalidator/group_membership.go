package configvalidator

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/dlclark/regexp2"

	"github.com/metacubex/mihomo/common/structure"
	"gopkg.in/yaml.v3"
)

// groupMembershipCatalog contains names only, never runtime adapters/providers.
// staticOrder excludes builtins, groups and asset leaves. Provider order comes
// ONLY from exact-transaction VerifiedAssets, never its leaves ownership map.
type groupMembershipCatalog struct {
	staticOrder               []string
	static, groups, providers map[string]bool
	assets                    *VerifiedAssets
}

type groupMembershipWork int

func (w *groupMembershipWork) spend(ctx context.Context, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n < 0 || n > MaxTreeNodes-int(*w) {
		return errors.New("group membership cumulative compatibility budget exceeded")
	}
	*w += groupMembershipWork(n)
	return nil
}

// checkGroupMemberships checks finite names-only membership profiles.
// Unsupported groups retain schema/reference checks, NOT a membership proof.
// The asset caller must already enforce transaction binding/generation fences.
// No profile can issue a semantic Verdict or elide explicit dependency edges.
func checkGroupMemberships(ctx context.Context, seq *yaml.Node, static, groups, providers map[string]bool, assets *VerifiedAssets) error {
	var work groupMembershipWork
	if err := preflightMembershipTree(ctx, seq, 0, &work); err != nil {
		return err
	}
	return checkGroupMembershipsPreflighted(ctx, seq, static, groups, providers, assets, &work)
}

// preflightMembershipTree accounts the already-parsed raw subtree before any
// map/option decode. Recursion is bounded by the existing plain-tree depth cap;
// no caller-sized traversal stack is allocated. Raw reference entries receive
// an extra charge before a decoder can materialize their slices. This does not
// bound yaml.v3 syntax-parser internals, which run earlier under byte/tree caps.
func preflightMembershipTree(ctx context.Context, node *yaml.Node, depth int, work *groupMembershipWork) error {
	if err := work.spend(ctx, 1); err != nil {
		return err
	}
	if node == nil || depth > MaxDepth || node.Alias != nil || node.Kind == yaml.AliasNode {
		return errors.New("plain membership tree required")
	}
	if node.Kind == yaml.MappingNode {
		if len(node.Content)%2 != 0 {
			return errors.New("plain membership mapping required")
		}
		for i := 0; i < len(node.Content); i += 2 {
			if err := ctx.Err(); err != nil {
				return err
			}
			key, value := node.Content[i], node.Content[i+1]
			if key == nil || value == nil {
				return errors.New("plain membership tree required")
			}
			if key.Value == "proxies" || key.Value == "use" {
				if err := work.spend(ctx, len(value.Content)); err != nil {
					return err
				}
			}
		}
	}
	for _, child := range node.Content {
		if err := preflightMembershipTree(ctx, child, depth+1, work); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// collectMembershipProviders preflights raw declarations and every key before
// allocating the declared-provider catalog. The same work counter subsequently
// covers group decoding/planning. Callers must pass already-parsed plain YAML.
func collectMembershipProviders(ctx context.Context, node *yaml.Node, work *groupMembershipWork) (map[string]bool, error) {
	if err := work.spend(ctx, 0); err != nil {
		return nil, err
	}
	if node != nil {
		if node.Kind != yaml.MappingNode || len(node.Content)%2 != 0 {
			return nil, errors.New("provider mapping required")
		}
		if err := preflightMembershipTree(ctx, node, 0, work); err != nil {
			return nil, err
		}
		if err := work.spend(ctx, len(node.Content)/2); err != nil {
			return nil, err
		}
	}
	providers := map[string]bool{}
	if node == nil {
		return providers, nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !nameOK(node.Content[i].Value) || node.Content[i+1].Kind != yaml.MappingNode {
			return nil, errors.New("invalid provider definition")
		}
		providers[node.Content[i].Value] = true
	}
	return providers, ctx.Err()
}

// checkGroupMembershipsPreflighted is used only after the entire group raw tree
// has been charged, including before checkGroupOptions on the reference path.
// membershipCoverage records necessary-check coverage only, never full
// semantic completeness. Unknown profiles remain visible to the final gate.
// Counts contain no names, expressions, paths, credentials or candidate bytes.
type membershipCoverage struct {
	checked, supported, unknown int
}

func checkGroupMembershipsPreflighted(ctx context.Context, seq *yaml.Node, static, groups, providers map[string]bool, assets *VerifiedAssets, work *groupMembershipWork) error {
	return checkGroupMembershipsCoverage(ctx, seq, static, groups, providers, assets, work, nil)
}

func checkGroupMembershipsCoverage(ctx context.Context, seq *yaml.Node, static, groups, providers map[string]bool, assets *VerifiedAssets, work *groupMembershipWork, coverage *membershipCoverage) (err error) {
	var observed membershipCoverage
	if coverage != nil {
		*coverage = membershipCoverage{}
		defer func() {
			if err == nil {
				*coverage = observed
			}
		}()
	}
	if err := work.spend(ctx, len(static)); err != nil {
		return err
	}
	if len(static) > MaxStaticNodes {
		return errors.New("static membership compatibility budget exceeded")
	}
	catalog := groupMembershipCatalog{static: static, groups: groups, providers: providers, assets: assets}
	catalog.staticOrder, err = sortedStaticMembershipNames(ctx, static)
	if err != nil {
		return err
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})
	for _, node := range seq.Content {
		if err := work.spend(ctx, 1); err != nil {
			return err
		}
		var mapping map[string]any
		if node.Kind != yaml.MappingNode || node.Decode(&mapping) != nil {
			return errors.New("plain group mapping required")
		}
		o := GroupCommonOption{Lazy: true}
		if decoder.Decode(mapping, &o) != nil {
			return errors.New("invalid group option encoding")
		}
		_, supported, err := planGroupMembership(ctx, o, catalog, work)
		if err != nil {
			return err
		}
		observed.checked++
		if supported {
			observed.supported++
		} else {
			observed.unknown++
		}
	}
	return ctx.Err()
}

// planGroupMembership mirrors ordered compatible members followed by effective
// use provider snapshots, for four group types. Filtering has a deliberately
// finite grammar; runtime type evidence is limited to fixed builtin leaves.
// supported=false is unknown, not acceptance. Results are private scratch; no
// options, YAML, caller slice/map or immutable asset snapshot is modified.
func planGroupMembership(ctx context.Context, o GroupCommonOption, c groupMembershipCatalog, work *groupMembershipWork) ([]string, bool, error) {
	if err := work.spend(ctx, 1+len(o.Proxies)+len(o.Use)); err != nil {
		return nil, false, err
	}
	switch o.Type {
	case "select", "url-test", "fallback", "load-balance":
	default:
		return nil, false, nil
	}
	if o.Filter != "" || o.ExcludeFilter != "" || o.ExcludeType != "" {
		return planFilteredGroupMembership(ctx, o, c, work)
	}
	// Replacement is sorted DECLARED provider names, not synthetic compatible
	// group providers or an evidence inventory. Even empty replacement wins.
	use := o.Use
	if o.IncludeAll || o.IncludeAllProviders {
		if err := work.spend(ctx, len(c.providers)); err != nil {
			return nil, false, err
		}
		var err error
		use, err = sortedStaticMembershipNames(ctx, c.providers)
		if err != nil {
			return nil, false, err
		}
	}
	// Preflight every reference and entire ordered emission BEFORE allocating
	// output. Missing evidence cannot be replaced with map iteration/inference.
	// Keep scanning on a miss so cancellation/budget covers all provider refs.
	complete := true
	for _, name := range use {
		if err := work.spend(ctx, 1); err != nil {
			return nil, false, err
		}
		if !c.providers[name] {
			return nil, true, errors.New("proxy provider reference not found")
		}
		if c.assets == nil {
			complete = false
			continue
		}
		order, ok := c.assets.providerOrder[name]
		if !ok || len(order) == 0 {
			complete = false
			continue
		}
		if err := work.spend(ctx, len(order)); err != nil {
			return nil, false, err
		}
	}
	if !complete {
		return nil, false, nil
	}
	fallback := o.EmptyFallback
	if fallback == "" {
		fallback = "COMPATIBLE"
	}
	if !membershipLeaf(fallback, c) {
		return nil, true, errors.New("empty-fallback must name a static/builtin leaf")
	}
	appendMember := func(out []string, name string) ([]string, error) {
		// Charge resolution and emission before appending; retain duplicates.
		if err := work.spend(ctx, 2); err != nil {
			return nil, err
		}
		if !membershipLeaf(name, c) && !c.groups[name] {
			return nil, errors.New("proxy reference not found")
		}
		return append(out, name), nil
	}
	var members []string
	var err error
	for _, name := range o.Proxies {
		if members, err = appendMember(members, name); err != nil {
			return nil, true, err
		}
	}
	if o.IncludeAll || o.IncludeAllProxies {
		for _, name := range c.staticOrder {
			if members, err = appendMember(members, name); err != nil {
				return nil, true, err
			}
		}
		// Parser fallback insertion is only for empty include-all-proxies
		// AND empty effective use, not provider-only groups.
		if len(members) == 0 && len(use) == 0 {
			if members, err = appendMember(members, fallback); err != nil {
				return nil, true, err
			}
		}
	}
	if len(members) == 0 && len(use) == 0 {
		return nil, true, errors.New("group use or proxies required")
	}
	// Runtime creates a synthetic provider only for compatible members.
	if len(members) != 0 && c.providers[o.Name] {
		return nil, true, errors.New("group/provider name collision")
	}
	for _, name := range use {
		for _, leaf := range c.assets.providerOrder[name] {
			if err := ctx.Err(); err != nil {
				return nil, true, err
			}
			members = append(members, leaf) // already charged in preflight
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	return members, true, nil
}

// Only literal runs, dots and anchors (optionally a leading (?i)) are evaluated.
// There are no quantifiers, alternatives, captures, classes or backreferences:
// regexp2 therefore has no attacker-controlled backtracking tree. Unsupported
// valid syntax stays unknown, never silently reinterpreted by a second engine.
// The existing group schema gate still diagnoses general malformed expressions.
const maxMembershipFilterBytes = 256
const maxMembershipFilterParts = 8
const maxMembershipFilterWork = 8 << 20

func membershipFilterParts(ctx context.Context, expression string, work *groupMembershipWork) ([]string, bool, error) {
	if err := work.spend(ctx, 0); err != nil {
		return nil, false, err
	}
	if expression == "" {
		return nil, true, nil
	}
	if len(expression) > MaxGroupRegexBytes || strings.Count(expression, "`")+1 > MaxGroupRegexParts {
		return nil, false, errors.New("group regex compatibility budget exceeded")
	}
	if err := work.spend(ctx, len(expression)); err != nil {
		return nil, false, err
	}
	if len(expression) > maxMembershipFilterBytes || strings.Count(expression, "`")+1 > maxMembershipFilterParts {
		return nil, false, nil
	}
	parts := strings.Split(expression, "`")
	for _, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		part = strings.TrimPrefix(part, "(?i)")
		for _, r := range part {
			switch r {
			case '\\', '*', '+', '?', '{', '}', '[', ']', '(', ')', '|':
				return nil, false, nil
			}
		}
	}
	return parts, true, nil
}

// All work, reference fanout, match attempts and worst-case name/program scans
// are charged before compiling or matching. This counter is local to a group;
// the shared tree counter additionally charges every potential match, compile
// byte and emission, so many individually small groups cannot evade the cap.
func planFilteredGroupMembership(ctx context.Context, o GroupCommonOption, c groupMembershipCatalog, work *groupMembershipWork) ([]string, bool, error) {
	filters, ok, err := membershipFilterParts(ctx, o.Filter, work)
	if err != nil || !ok {
		return nil, false, err
	}
	excludes, ok, err := membershipFilterParts(ctx, o.ExcludeFilter, work)
	if err != nil || !ok {
		return nil, false, err
	}
	if len(o.ExcludeType) > maxMembershipFilterBytes {
		return nil, false, errors.New("group membership cumulative compatibility budget exceeded")
	}
	if err := work.spend(ctx, len(o.ExcludeType)); err != nil {
		return nil, false, err
	}
	use := o.Use
	if o.IncludeAll || o.IncludeAllProviders {
		if err := work.spend(ctx, len(c.providers)); err != nil {
			return nil, false, err
		}
		use, err = sortedStaticMembershipNames(ctx, c.providers)
		if err != nil {
			return nil, false, err
		}
	}
	complete := true
	providerLeaves := 0
	for _, name := range use {
		if err := work.spend(ctx, 1); err != nil {
			return nil, false, err
		}
		if !c.providers[name] {
			return nil, true, errors.New("proxy provider reference not found")
		}
		if c.assets == nil || len(c.assets.providerOrder[name]) == 0 {
			complete = false
			continue
		}
		order := c.assets.providerOrder[name]
		if len(order) > MaxStaticNodes {
			return nil, false, errors.New("static membership compatibility budget exceeded")
		}
		if err := work.spend(ctx, len(order)); err != nil {
			return nil, false, err
		}
		providerLeaves += len(order)
		for _, leaf := range order {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if !nameOK(leaf) {
				return nil, false, errors.New("invalid membership name")
			}
		}
	}
	if !complete {
		return nil, false, nil
	}
	if len(c.static) > MaxStaticNodes || len(c.staticOrder) > MaxStaticNodes {
		return nil, false, errors.New("static membership compatibility budget exceeded")
	}
	for _, names := range [][]string{o.Proxies, c.staticOrder} {
		if err := work.spend(ctx, len(names)); err != nil {
			return nil, false, err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if !nameOK(name) {
				return nil, false, errors.New("invalid membership name")
			}
		}
	}
	// No static/provider YAML label is an adapter Type().String() proof.
	// Filtering fixed builtins is source-derived; all other type profiles
	// remain unknown until independently pinned runtime-type evidence exists.
	if o.ExcludeType != "" {
		if len(use) != 0 {
			return nil, false, nil
		}
		for _, name := range o.Proxies {
			if builtinMembershipType(name, c) == "" {
				return nil, false, nil
			}
		}
		if (o.IncludeAll || o.IncludeAllProxies) && len(c.staticOrder) != 0 {
			return nil, false, nil
		}
	}
	fallback := o.EmptyFallback
	if fallback == "" {
		fallback = "COMPATIBLE"
	}
	if !membershipLeaf(fallback, c) {
		return nil, true, errors.New("empty-fallback must name a static/builtin leaf")
	}
	if !nameOK(fallback) {
		return nil, false, errors.New("invalid membership name")
	}
	if o.ExcludeType != "" && (o.IncludeAll || o.IncludeAllProxies) && len(o.Proxies) == 0 && builtinMembershipType(fallback, c) == "" {
		return nil, false, nil
	}
	// Conservative upper bound includes duplicate include-all matches, the
	// initial fallback and every leaf from repeated provider references.
	n := len(o.Proxies) + providerLeaves + 1
	if o.IncludeAll || o.IncludeAllProxies {
		multiplier := len(filters)
		if multiplier == 0 {
			multiplier = 1
		}
		n += len(c.staticOrder) * multiplier
	}
	if err := work.spend(ctx, n); err != nil {
		return nil, false, err
	}
	attempts := 0
	scanWork := 0
	charge := func(count int, parts []string) error {
		for _, part := range parts {
			if err := ctx.Err(); err != nil {
				return err
			}
			cost := (MaxNameBytes + 1) * (len(part) + 1)
			if count > (maxMembershipFilterWork-scanWork)/cost {
				return errors.New("group membership regex work budget exceeded")
			}
			scanWork += count * cost
			attempts += count
		}
		return nil
	}
	if o.IncludeAll || o.IncludeAllProxies {
		if err := charge(len(c.staticOrder), filters); err != nil {
			return nil, false, err
		}
	}
	if err := charge(providerLeaves, filters); err != nil {
		return nil, false, err
	}
	if len(use)+1 > 1 && len(filters) > 1 {
		if err := charge(n, filters); err != nil {
			return nil, false, err
		}
	}
	if err := charge(n, excludes); err != nil {
		return nil, false, err
	}
	typeParts := 0
	if o.ExcludeType != "" {
		typeParts = strings.Count(o.ExcludeType, "|") + 1
	}
	if err := work.spend(ctx, attempts+(scanWork+MaxNameBytes)/(MaxNameBytes+1)+n*(len(filters)+len(excludes)+typeParts+1)); err != nil {
		return nil, false, err
	}
	compile := func(parts []string) ([]*regexp2.Regexp, error) {
		out := make([]*regexp2.Regexp, 0, len(parts))
		for _, part := range parts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			re, err := regexp2.Compile(part, regexp2.None)
			if err != nil {
				return nil, errors.New("invalid group filter syntax")
			}
			out = append(out, re)
		}
		return out, ctx.Err()
	}
	regs, err := compile(filters)
	if err != nil {
		return nil, false, err
	}
	negative, err := compile(excludes)
	if err != nil {
		return nil, false, err
	}
	match := func(re *regexp2.Regexp, name string) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		matched, err := re.MatchString(name)
		if err != nil {
			return false, errors.New("group membership filter evaluation failed")
		}
		return matched, ctx.Err()
	}
	members := make([]string, 0, n)
	appendCompatible := func(name string) error {
		if !membershipLeaf(name, c) && !c.groups[name] {
			return errors.New("proxy reference not found")
		}
		members = append(members, name)
		return nil
	}
	for _, name := range o.Proxies {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if err := appendCompatible(name); err != nil {
			return nil, true, err
		}
	}
	if o.IncludeAll || o.IncludeAllProxies {
		for _, name := range c.staticOrder {
			if len(regs) == 0 {
				if err := appendCompatible(name); err != nil {
					return nil, true, err
				}
			}
			for _, re := range regs {
				matched, err := match(re, name)
				if err != nil {
					return nil, false, err
				}
				if matched {
					if err := appendCompatible(name); err != nil {
						return nil, true, err
					}
				}
			}
		}
		if len(members) == 0 && len(use) == 0 {
			members = append(members, fallback)
		}
	}
	if len(members) == 0 && len(use) == 0 {
		return nil, true, errors.New("group use or proxies required")
	}
	compatible := len(members) != 0
	if compatible && c.providers[o.Name] {
		return nil, true, errors.New("group/provider name collision")
	}
	for _, name := range use {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		order := c.assets.providerOrder[name]
		if len(regs) == 0 {
			members = append(members, order...)
			continue
		}
		seen := map[string]bool{}
		for _, re := range regs {
			for _, leaf := range order {
				matched, err := match(re, leaf)
				if err != nil {
					return nil, false, err
				}
				if matched && !seen[leaf] {
					seen[leaf] = true
					members = append(members, leaf)
				}
			}
		}
	}
	providerCount := len(use)
	if compatible {
		providerCount++
	}
	if providerCount > 1 && len(regs) > 1 {
		ordered := make([]string, 0, len(members))
		seen := map[string]bool{}
		for _, re := range regs {
			for _, name := range members {
				matched, err := match(re, name)
				if err != nil {
					return nil, false, err
				}
				if matched && !seen[name] {
					seen[name] = true
					ordered = append(ordered, name)
				}
			}
		}
		for _, name := range members {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if !seen[name] {
				seen[name] = true
				ordered = append(ordered, name)
			}
		}
		members = ordered
	}
	var types []string
	if o.ExcludeType != "" {
		types = strings.Split(o.ExcludeType, "|")
	}
	out := make([]string, 0, len(members))
	for _, name := range members {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		excluded := false
		for _, re := range negative {
			matched, err := match(re, name)
			if err != nil {
				return nil, false, err
			}
			if matched {
				excluded = true
				break
			}
		}
		for _, typ := range types {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if strings.EqualFold(builtinMembershipType(name, c), typ) {
				excluded = true
				break
			}
		}
		if !excluded {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		out = append(out, fallback) // final fallback is not filtered again
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func builtinMembershipType(name string, c groupMembershipCatalog) string {
	if c.static[name] || c.groups[name] {
		return ""
	}
	switch name {
	case "DIRECT":
		return "Direct"
	case "REJECT":
		return "Reject"
	case "REJECT-DROP":
		return "RejectDrop"
	case "COMPATIBLE":
		return "Compatible"
	case "PASS":
		return "Pass"
	case "PASS-RULE":
		return "PassRule"
	default:
		return ""
	}
}

func sortedStaticMembershipNames(ctx context.Context, static map[string]bool) ([]string, error) {
	out := make([]string, 0, len(static))
	for name := range static {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func membershipLeaf(name string, c groupMembershipCatalog) bool {
	if c.groups[name] {
		return false
	}
	if c.static[name] {
		return true
	}
	switch name {
	case "DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE":
		return true
	default:
		return false
	}
}
