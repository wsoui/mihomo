package configvalidator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestRegexFreeGroupMembershipPlan(t *testing.T) {
	base := groupMembershipCatalog{
		staticOrder: []string{"a", "z"},
		static:      map[string]bool{"a": true, "z": true},
		groups:      map[string]bool{"g": true, "child": true},
		providers:   map[string]bool{},
	}
	for _, tc := range []struct {
		name           string
		o              GroupCommonOption
		providers      map[string]bool
		want           []string
		supported, bad bool
	}{
		{"sorted-static-and-duplicates", GroupCommonOption{Proxies: []string{"z"}, IncludeAllProxies: true}, nil, []string{"z", "a", "z"}, true, false},
		{"explicit-order", GroupCommonOption{Proxies: []string{"z", "z", "a", "child", "DIRECT"}}, nil, []string{"z", "z", "a", "child", "DIRECT"}, true, false},
		{"use-replaced-empty", GroupCommonOption{Proxies: []string{"a"}, Use: []string{"missing"}, IncludeAllProviders: true}, nil, []string{"a"}, true, false},
		{"include-all", GroupCommonOption{Use: []string{"missing"}, IncludeAll: true}, nil, []string{"a", "z"}, true, false},
		{"ordinary-empty", GroupCommonOption{}, nil, nil, true, true},
		{"ordinary-fallback-not-inserted", GroupCommonOption{EmptyFallback: "a"}, nil, nil, true, true},
		{"all-providers-empty", GroupCommonOption{IncludeAllProviders: true}, nil, nil, true, true},
		{"missing-reference", GroupCommonOption{Proxies: []string{"secret-missing-sentinel"}}, nil, nil, true, true},
		{"group-fallback", GroupCommonOption{Proxies: []string{"a"}, EmptyFallback: "child"}, nil, nil, true, true},
		{"missing-fallback", GroupCommonOption{Proxies: []string{"a"}, EmptyFallback: "secret-sentinel"}, nil, nil, true, true},
		{"collision-from-expansion", GroupCommonOption{IncludeAllProxies: true}, map[string]bool{"g": true}, nil, true, true},
		{"provider-outside", GroupCommonOption{Use: []string{"p"}}, map[string]bool{"p": true}, nil, false, false},
		{"provider-replacement-outside", GroupCommonOption{Proxies: []string{"a"}, IncludeAllProviders: true}, map[string]bool{"p": true}, nil, false, false},
		{"positive-regex-outside", GroupCommonOption{Proxies: []string{"a"}, Filter: "(a+)+$"}, nil, nil, false, false},
		{"exclude-regex-outside", GroupCommonOption{Proxies: []string{"a"}, ExcludeFilter: "(?=x)x"}, nil, nil, false, false},
		{"literal-filter", GroupCommonOption{Proxies: []string{"a"}, Filter: "a"}, nil, []string{"a"}, true, false},
		{"include-all-overlap", GroupCommonOption{IncludeAllProxies: true, Filter: "a|z"}, nil, nil, false, false},
		{"type-exclusion-outside", GroupCommonOption{Proxies: []string{"a"}, ExcludeType: "HTTP"}, nil, nil, false, false},
		{"unknown-type-outside", GroupCommonOption{Type: "relay", Proxies: []string{"a"}}, nil, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.o
			o.Name = "g"
			if o.Type == "" {
				o.Type = "select"
			}
			c := base
			if tc.providers != nil {
				c.providers = tc.providers
			}
			before, _ := json.Marshal(o)
			catalogBefore, _ := json.Marshal(c.staticOrder)
			var work groupMembershipWork
			got, supported, err := planGroupMembership(context.Background(), o, c, &work)
			if (err != nil) != tc.bad || supported != tc.supported || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got=%v supported=%v err=%v", got, supported, err)
			}
			if err != nil && strings.Contains(err.Error(), "sentinel") {
				t.Fatal("input leaked")
			}
			after, _ := json.Marshal(o)
			catalogAfter, _ := json.Marshal(c.staticOrder)
			if !bytes.Equal(before, after) || !bytes.Equal(catalogBefore, catalogAfter) {
				t.Fatal("input modified")
			}
		})
	}
	for _, typ := range []string{"select", "url-test", "fallback", "load-balance"} {
		for _, fallback := range []string{"", "DIRECT"} {
			c := groupMembershipCatalog{groups: map[string]bool{"g": true}}
			var work groupMembershipWork
			got, supported, err := planGroupMembership(context.Background(), GroupCommonOption{Name: "g", Type: typ, IncludeAllProxies: true, EmptyFallback: fallback}, c, &work)
			want := fallback
			if want == "" {
				want = "COMPATIBLE"
			}
			if err != nil || !supported || !reflect.DeepEqual(got, []string{want}) {
				t.Fatalf("empty expansion: %v %v %v", got, supported, err)
			}
		}
	}
}

func TestGroupMembershipIntegrationAndBudgets(t *testing.T) {
	for _, tc := range []struct {
		fields string
		bad    bool
	}{
		{"proxies: [z, child], include-all-proxies: true", false},
		{"proxies: [z], use: [missing], include-all-providers: true", false},
		{"include-all-providers: true", true},
		{"empty-fallback: z", true},
		{"include-all-proxies: true", false},
	} {
		raw := []byte("proxies: [{name: z, type: http, server: example.invalid, port: 80}, {name: a, type: socks5, server: example.invalid, port: 1080}]\nproxy-groups: [{name: child, type: select, proxies: [z], default-selected: missing}, {name: g, type: select, " + tc.fields + "}]\nrules: ['MATCH,z']\n")
		before := append([]byte(nil), raw...)
		err := checkReferences(context.Background(), raw)
		if (err != nil) != tc.bad {
			t.Fatalf("%s: %v", tc.fields, err)
		}
		if !bytes.Equal(raw, before) {
			t.Fatal("AST input modified")
		}
		r := semanticRequest(t, string(raw), string(raw), operationEnvelope{Kind: "config.validate"})
		if v, err := Validate(context.Background(), r); err == nil || v.Approved {
			t.Fatal("membership enabled approval")
		}
	}
	// Actual wrapper obtains sorted configured names, not caller/config order.
	seq := field(optionNode(t, "groups: [{name: g, type: select, include-all-proxies: true}]"), "groups")
	var sortedWork groupMembershipWork
	sorted, err := sortedStaticMembershipNames(context.Background(), map[string]bool{"z": true, "a": true})
	if err != nil || !reflect.DeepEqual(sorted, []string{"a", "z"}) {
		t.Fatalf("static names not sorted: %v %v", sorted, err)
	}
	got, supported, err := planGroupMembership(context.Background(), GroupCommonOption{Name: "g", Type: "select", IncludeAllProxies: true, EmptyFallback: "a"}, groupMembershipCatalog{staticOrder: sorted, static: map[string]bool{"z": true, "a": true}, groups: map[string]bool{"g": true}}, &sortedWork)
	if err != nil || !supported || !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Fatalf("static names not sorted: %v %v %v", got, supported, err)
	}
	if err := checkGroupMemberships(context.Background(), seq, map[string]bool{"z": true, "a": true}, map[string]bool{"g": true}, map[string]bool{"g": true}, nil); err == nil {
		t.Fatal("expanded collision missed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if checkGroupMemberships(ctx, seq, nil, nil, nil, nil) == nil {
		t.Fatal("cancellation ignored")
	}
	ctx, cancel = context.WithCancel(context.Background())
	mid := &cancelOnFirstErrContext{Context: ctx, cancel: cancel}
	var partialWork groupMembershipWork
	if got, _, err := planGroupMembership(mid, GroupCommonOption{Type: "select", Proxies: []string{"DIRECT", "REJECT", "PASS"}}, groupMembershipCatalog{}, &partialWork); got != nil || !errors.Is(err, context.Canceled) || partialWork == 0 {
		t.Fatal("mid-expansion cancellation ignored or partial result returned")
	}
	cancel()
	work := groupMembershipWork(MaxTreeNodes - 1)
	if got, _, err := planGroupMembership(context.Background(), GroupCommonOption{Type: "select", Proxies: []string{"DIRECT"}}, groupMembershipCatalog{}, &work); err == nil || got != nil {
		t.Fatal("preallocation budget ignored")
	}
	// Aggregate exhaustion across many individually small groups, not just a
	// per-group cap. The bounded AST remains well below MaxTreeNodes.
	names := map[string]bool{}
	for i := 0; i < MaxStaticNodes; i++ {
		names[strings.Repeat("a", i+1)] = true
	}
	many := "groups: [" + strings.Repeat("{name: g, type: select, include-all-proxies: true},", 110) + "]"
	if checkGroupMemberships(context.Background(), field(optionNode(t, many), "groups"), names, map[string]bool{"g": true}, nil, nil) == nil {
		t.Fatal("cumulative expansion budget ignored")
	}
	// Explicit dependency guards remain active even when membership is
	// unsupported by a nonempty filter; filtering cannot hide missing leaves or
	// group/dialer cycles from the conservative graph pass.
	for _, raw := range []string{
		"proxies: [{name: a, type: http, server: example.invalid, port: 80}]\nproxy-groups: [{name: g, type: select, proxies: [missing], filter: 'a'}]\n",
		"proxies: [{name: a, type: http, server: example.invalid, port: 80}]\nproxy-groups: [{name: g, type: select, proxies: [h], filter: 'a'}, {name: h, type: select, proxies: [g], filter: 'a'}]\n",
		"proxies: [{name: a, type: http, server: example.invalid, port: 80, dialer-proxy: g}]\nproxy-groups: [{name: g, type: select, proxies: [a], exclude-filter: 'a'}]\n",
	} {
		if checkReferences(context.Background(), []byte(raw)) == nil {
			t.Fatal("unsupported filter hid explicit graph error")
		}
	}
	// A fallback generated by empty include-all-proxies also participates in
	// the collision fence when the group shares a provider name.
	fallbackOnly := []byte("proxies: []\nproxy-providers: {g: {type: file, path: /never-open}}\nproxy-groups: [{name: g, type: select, include-all-proxies: true}]\n")
	if checkReferences(context.Background(), fallbackOnly) == nil {
		t.Fatal("fallback-generated collision missed")
	}
}

func TestRegexFreeMembershipAssetPathNeverApproves(t *testing.T) {
	r, manifest, blobs, pins := assetFixture(t)
	// Provider remains declared/pinned but is not used by this group, placing
	// membership in the exact provider-free profile even on the asset path.
	r.Baseline = bytes.Replace(r.Baseline, []byte(", use: [p]"), nil, 1)
	r.Candidate = append([]byte(nil), r.Baseline...)
	r.Operation = []byte(`{"Kind":"config.validate","Payload":{}}`)
	r.Binding.Baseline = digest(r.Baseline)
	r.Binding.Candidate = digest(r.Candidate)
	r.Binding.Operation = digest(r.Operation)
	snapshot := loadAssets(t, manifest, blobs)
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := proof.CheckTransaction(context.Background(), r, pins); err != nil {
		t.Fatal(err)
	}
	if v, err := ValidateWithAssets(context.Background(), r, snapshot, pins); err == nil || v.Approved {
		t.Fatal("asset membership enabled approval")
	}
}

func TestPinnedGroupMembershipSourceParity(t *testing.T) {
	keys := map[string][]string{
		"adapter/outboundgroup/parser.go":      {"ParseProxyGroup", "getProxies", "getProviders"},
		"adapter/outboundgroup/groupbase.go":   {"NewGroupBase", "*GroupBase.GetProxies"},
		"adapter/outboundgroup/selector.go":    {"NewSelector"},
		"adapter/outboundgroup/urltest.go":     {"NewURLTest"},
		"adapter/outboundgroup/fallback.go":    {"NewFallback"},
		"adapter/outboundgroup/loadbalance.go": {"NewLoadBalance"},
		"adapter/provider/provider.go":         {"NewCompatibleProvider", "*baseProvider.Proxies", "NewProxiesParser", "NewProxySetProvider", "*baseProvider.setProxies", "type ProxySchema"},
		"adapter/provider/parser.go":           {"ParseProxyProvider", "type proxyProviderSchema", "type healthCheckSchema"},
		"adapter/provider/override.go":         {"*overrideSchema.Apply", "type overrideSchema"},
		"component/resource/fetcher.go":        {"NewFetcher", "*Fetcher[V].loadBuf"},
		"config/config.go":                     {"parseProxies"},
		"config/utils.go":                      {"proxyGroupsDagSort"},
	}
	raw, err := os.ReadFile("testdata/group_membership_source.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshots map[string]map[string]string
	if err := json.Unmarshal(raw, &snapshots); err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != len(keys) {
		t.Fatal("incomplete source inventory")
	}
	for path, expected := range keys {
		if len(snapshots[path]) != len(expected) {
			t.Fatal("incomplete declaration inventory", path)
		}
		for _, key := range expected {
			if _, ok := snapshots[path][key]; !ok {
				t.Fatal("missing source key", path, key)
			}
		}
		source, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(snapshots[path], normalizedMembershipSource(t, source, snapshots[path])) {
			t.Fatal("group membership source drift", path)
		}
	}
	for _, tc := range []struct{ path, old, next string }{
		{"adapter/outboundgroup/parser.go", "groupOption.Use = AllProviders", "groupOption.Use = append(groupOption.Use, AllProviders...)"},
		{"adapter/outboundgroup/parser.go", "if groupOption.IncludeAllProxies {", "if groupOption.IncludeAllProviders {"},
		{"adapter/outboundgroup/parser.go", "groupOption.Proxies = append(groupOption.Proxies, AllProxies...)", "groupOption.Proxies = append(AllProxies, groupOption.Proxies...)"},
		{"adapter/provider/parser.go", `provider:"filter,omitempty"`, `provider:"proxy,omitempty"`},
		{"adapter/provider/provider.go", `yaml:"proxies"`, `yaml:"ignored-proxies"`},
		{"adapter/provider/override.go", `provider:"additional-prefix,omitempty"`, `provider:"proxy,omitempty"`},
		{"adapter/provider/provider.go", "for idx, mapping := range schema.Proxies {", "for idx, mapping := range append(schema.Proxies[1:], schema.Proxies[0]) {"},
		{"adapter/provider/provider.go", "proxies = append(proxies, proxy)", "proxies = append([]C.Proxy{proxy}, proxies...)"},
		{"adapter/provider/provider.go", "bp.proxies = proxies", "bp.proxies = append(proxies[1:], proxies[0])"},
		{"component/resource/fetcher.go", "f.onUpdate(contents)", "f.onUpdate(lo.Empty[V]())"},
		{"config/config.go", "slices.Sort(AllProviders)", "slices.Sort(AllProxies)"},
		{"adapter/outboundgroup/groupbase.go", "if pd.VehicleType() == P.Compatible {", "if pd.VehicleType() != P.Compatible {"},
		{"adapter/provider/provider.go", "pd := \u0026compatibleProvider{\n\t\tbaseProvider: baseProvider{\n\t\t\tname:        name,\n\t\t\tproxies:     proxies,", "pd := \u0026compatibleProvider{\n\t\tbaseProvider: baseProvider{\n\t\t\tname:        name,\n\t\t\tproxies:     append([]C.Proxy(nil), proxies...),"},
	} {
		source, err := os.ReadFile("../../" + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		changed := bytes.Replace(source, []byte(tc.old), []byte(tc.next), 1)
		if bytes.Equal(source, changed) || reflect.DeepEqual(snapshots[tc.path], normalizedMembershipSource(t, changed, snapshots[tc.path])) {
			t.Fatal("negative drift control failed", tc.old)
		}
	}
}

// Membership-specific source-only normalizer includes full type declarations,
// including all fields and tags; function-only fences miss decoder semantics.
func normalizedMembershipSource(t *testing.T, source []byte, wanted map[string]string) map[string]string {
	t.Helper()
	found := normalizedRuleSource(t, source, wanted)
	f, err := parser.ParseFile(token.NewFileSet(), "source.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typ := spec.(*ast.TypeSpec)
			key := "type " + typ.Name.Name
			if _, ok := wanted[key]; !ok {
				continue
			}
			var b bytes.Buffer
			// Pin a complete standalone declaration, not selected fields or tags.
			full := &ast.GenDecl{Tok: token.TYPE, Specs: []ast.Spec{typ}}
			if err := format.Node(&b, token.NewFileSet(), full); err != nil {
				t.Fatal(err)
			}
			found[key] = b.String()
		}
	}
	return found
}
