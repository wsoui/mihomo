package configvalidator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// YAML declaration, manifest and payload order intentionally disagree with the
// desired sorted provider-name order, and p's leaf order is NOT alphabetical.
func providerMembershipFixture(t *testing.T, typ, fields string) (Request, *AssetSnapshot, CatalogExpectation, []byte, map[string][]byte) {
	t.Helper()
	raw := "proxy-providers:\n z-provider: {type: file, path: /never-open/z}\n p: {type: http, url: https://example.invalid/never-fetch}\nproxies: [{name: static-z, type: http, server: example.invalid, port: 80}, {name: static-a, type: socks5, server: example.invalid, port: 1080}]\nproxy-groups: [{name: g, type: " + typ + ", " + fields + "}]\nrules: ['MATCH,static-a']\n"
	r := semanticRequest(t, raw, raw, operationEnvelope{Kind: "config.validate"})
	doc, err := parse(r.Baseline, MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	blobs := map[string][]byte{
		"p-cache": []byte("proxies: [{name: z, type: http}, {name: a, type: socks5}]\n"),
		"z-cache": []byte("proxies: [{name: tail, type: http}]\n"),
	}
	m := AssetManifest{Version: AssetManifestVersion, Dialect: r.Binding.Dialect, Generation: "ordered-generation"}
	for _, p := range []struct{ name, id string }{{"z-provider", "z-cache"}, {"p", "p-cache"}} {
		decl, err := declarationDigest(field(field(doc.Content[0], "proxy-providers"), p.name))
		if err != nil {
			t.Fatal(err)
		}
		m.Entries = append(m.Entries, AssetEntry{ID: p.id, Kind: "proxy-provider-yaml", Provider: p.name, Declaration: decl, SHA256: digest(blobs[p.id])})
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	pins := CatalogExpectation{Digest: digest(manifest), Generation: m.Generation}
	r.Binding.AssetCatalog, r.Binding.AssetGeneration = pins.Digest, pins.Generation
	snapshot, err := LoadPinnedAssetSnapshot(context.Background(), manifest, blobs, pins.Digest)
	if err != nil {
		t.Fatal(err)
	}
	return r, snapshot, pins, manifest, blobs
}

func providerMembershipCatalog(proof *VerifiedAssets) groupMembershipCatalog {
	return groupMembershipCatalog{
		staticOrder: []string{"static-a", "static-z"},
		static:      map[string]bool{"static-a": true, "static-z": true},
		groups:      map[string]bool{"g": true}, providers: map[string]bool{"p": true, "z-provider": true}, assets: proof,
	}
}

func TestPinnedProviderMembershipOrderAndIsolation(t *testing.T) {
	for _, typ := range []string{"select", "url-test", "fallback", "load-balance"} {
		t.Run(typ, func(t *testing.T) {
			r, snapshot, pins, manifest, blobs := providerMembershipFixture(t, typ, "proxies: [static-z], use: [z-provider, p, p]")
			proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(snapshot.providerOrder["p"], []string{"z", "a"}) || !reflect.DeepEqual(proof.providerOrder, snapshot.providerOrder) {
				t.Fatal("admitted order not retained")
			}
			beforeRaw := append([]byte(nil), r.Candidate...)
			beforeOrder, _ := json.Marshal(snapshot.providerOrder)
			// Caller buffers/maps are disposable after loading. No shared backing
			// arrays can supply or mutate the private ordered evidence.
			for i := range manifest {
				manifest[i] = '!'
			}
			for key, blob := range blobs {
				for i := range blob {
					blob[i] = '!'
				}
				delete(blobs, key)
			}
			c := providerMembershipCatalog(proof)
			for _, tc := range []struct {
				o    GroupCommonOption
				want []string
			}{
				{GroupCommonOption{Proxies: []string{"static-z"}, Use: []string{"z-provider", "p", "p"}}, []string{"static-z", "tail", "z", "a", "z", "a"}},
				{GroupCommonOption{Use: []string{"p"}}, []string{"z", "a"}},
				{GroupCommonOption{Proxies: []string{"DIRECT", "static-z"}, Use: []string{"p"}, IncludeAllProxies: true}, []string{"DIRECT", "static-z", "static-a", "static-z", "z", "a"}},
				{GroupCommonOption{Use: []string{"missing", "p", "p"}, IncludeAllProviders: true}, []string{"z", "a", "tail"}},
				{GroupCommonOption{Proxies: []string{"static-z"}, Use: []string{"missing"}, IncludeAll: true}, []string{"static-z", "static-a", "static-z", "z", "a", "tail"}},
			} {
				o := tc.o
				o.Name, o.Type = "g", typ
				// Spare capacity catches accidental append into option backing arrays.
				pbuf := append(append(make([]string, 0, len(o.Proxies)+3), o.Proxies...), "canary", "canary", "canary")
				o.Proxies = pbuf[:len(o.Proxies)]
				pBefore := append([]string(nil), pbuf...)
				ubuf := append(append(make([]string, 0, len(o.Use)+2), o.Use...), "use-canary", "use-canary")
				o.Use = ubuf[:len(o.Use)]
				uBefore := append([]string(nil), ubuf...)
				inputBefore, _ := json.Marshal(o)
				var work groupMembershipWork
				got, supported, err := planGroupMembership(context.Background(), o, c, &work)
				if err != nil || !supported || !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("%+v: %v %v %v", o, got, supported, err)
				}
				// Returned output must not alias immutable snapshot or caller input.
				got[len(got)-1] = "changed-result"
				after, _ := json.Marshal(o)
				if !bytes.Equal(inputBefore, after) || !reflect.DeepEqual(pbuf, pBefore) || !reflect.DeepEqual(ubuf, uBefore) {
					t.Fatal("caller options/backing array modified")
				}
			}
			if err := proof.CheckTransaction(context.Background(), r, pins); err != nil {
				t.Fatal(err)
			}
			afterOrder, _ := json.Marshal(snapshot.providerOrder)
			if !bytes.Equal(beforeOrder, afterOrder) || !bytes.Equal(beforeRaw, r.Candidate) {
				t.Fatal("immutable order or AST input modified")
			}
			for _, validate := range []func() (Verdict, error){
				func() (Verdict, error) { return Validate(context.Background(), r) },
				func() (Verdict, error) { return ValidateWithAssets(context.Background(), r, snapshot, pins) },
			} {
				if v, err := validate(); err == nil || v.Approved || !strings.Contains(err.Error(), "no approval issued") {
					t.Fatalf("expected final semantic decline, got %+v %v", v, err)
				}
			}
		})
	}
}

func TestProviderMembershipMissingEvidenceAndFallbackGuards(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	base := providerMembershipCatalog(proof)
	o := GroupCommonOption{Name: "g", Type: "select", Use: []string{"p"}}
	for _, assets := range []*VerifiedAssets{nil, {leaves: proof.leaves}, {providerOrder: map[string][]string{"p": nil}}, {providerOrder: map[string][]string{"z-provider": {"tail"}}, leaves: proof.leaves}} {
		c := base
		c.assets = assets
		var work groupMembershipWork
		if got, supported, err := planGroupMembership(context.Background(), o, c, &work); got != nil || supported || err != nil {
			t.Fatalf("missing evidence inferred order: %v %v %v", got, supported, err)
		}
	}
	// Evidence inventory is not a substitute for declared provider names.
	c := base
	c.providers = map[string]bool{}
	var work groupMembershipWork
	if _, _, err := planGroupMembership(context.Background(), o, c, &work); err == nil {
		t.Fatal("undeclared use accepted")
	}
	for _, fallback := range []string{"a", "g", "missing"} {
		bad := o
		bad.EmptyFallback = fallback
		work = 0
		if _, _, err := planGroupMembership(context.Background(), bad, base, &work); err == nil {
			t.Fatal("non-static fallback accepted")
		}
	}
	// No compatible fallback is prepended when effective providers exist, even
	// if include-all-proxies expands to an empty static set.
	c = base
	c.static, c.staticOrder = nil, nil
	work = 0
	o.IncludeAllProxies = true
	if got, supported, err := planGroupMembership(context.Background(), o, c, &work); err != nil || !supported || !reflect.DeepEqual(got, []string{"z", "a"}) {
		t.Fatalf("provider-only fallback: %v %v %v", got, supported, err)
	}
	// A provider-only group does not create a synthetic compatible provider.
	o.Name = "p"
	work = 0
	if _, supported, err := planGroupMembership(context.Background(), o, c, &work); err != nil || !supported {
		t.Fatal("provider-only name collision", err)
	}
	o.Proxies = []string{"DIRECT"}
	work = 0
	if _, _, err := planGroupMembership(context.Background(), o, c, &work); err == nil {
		t.Fatal("compatible collision missed")
	}
	for _, filter := range []GroupCommonOption{{Filter: "(a+)+$"}, {Filter: "(?=a)a"}, {ExcludeType: "HTTP"}} {
		filter.Type, filter.Use = "select", []string{"p"}
		work = 0
		if got, supported, err := planGroupMembership(context.Background(), filter, base, &work); err != nil || supported || got != nil {
			t.Fatal("filter/type semantics inferred")
		}
	}
	badPins := pins
	badPins.Generation += "-rotated"
	if _, err := VerifyAssetEvidence(context.Background(), r, snapshot, badPins); err == nil {
		t.Fatal("stale evidence verified")
	}
	if err := proof.CheckTransaction(context.Background(), r, badPins); err == nil {
		t.Fatal("generation fence lost")
	}
	bad := r
	bad.Candidate = append([]byte("# different transaction\n"), r.Candidate...)
	bad.Binding.Candidate = digest(bad.Candidate)
	if err := proof.CheckTransaction(context.Background(), bad, pins); err == nil {
		t.Fatal("transaction fence lost")
	}
	if err := checkReferencesAssets(context.Background(), bad.Candidate, proof); err == nil {
		t.Fatal("candidate fence lost")
	}
}

func TestProviderMembershipCancellationAndCumulativeBudget(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p, p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	c := providerMembershipCatalog(proof)
	o := GroupCommonOption{Type: "select", Use: []string{"p", "p"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var work groupMembershipWork
	if got, _, err := planGroupMembership(ctx, o, c, &work); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	mid := &cancelOnFirstErrContext{Context: ctx, cancel: cancel}
	work = 0
	if got, _, err := planGroupMembership(mid, o, c, &work); got != nil || !errors.Is(err, context.Canceled) || work == 0 {
		t.Fatal("provider preflight cancellation ignored")
	}
	// Option charge succeeds, but duplicate ref + leaf emission preflight does
	// not. No partial members or provider-order append escapes the limit.
	work = MaxTreeNodes - 8
	if got, _, err := planGroupMembership(context.Background(), o, c, &work); got != nil || err == nil {
		t.Fatal("duplicate provider emission budget missed")
	}
	// Unknown evidence still spends each provider reference, not just one.
	c.assets = nil
	work = MaxTreeNodes - 4
	if got, _, err := planGroupMembership(context.Background(), o, c, &work); got != nil || err == nil {
		t.Fatal("missing evidence reference budget missed")
	}
	c = providerMembershipCatalog(proof)
	// One cumulative counter across groups, not a fresh per-group allowance.
	work = 0
	for i := 0; i < MaxTreeNodes; i++ {
		got, _, err := planGroupMembership(context.Background(), o, c, &work)
		if err != nil {
			if got != nil || i == 0 {
				t.Fatal("bad cumulative failure")
			}
			return
		}
	}
	t.Fatal("cumulative provider budget ignored")
}

// Cancel after preflight has passed, while emitting provider leaves.
type providerEmissionCancelContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *providerEmissionCancelContext) Err() error {
	c.checks++
	if c.checks == 5 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestProviderMembershipEmissionAndWrapperBudgets(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	c := providerMembershipCatalog(proof)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	during := &providerEmissionCancelContext{Context: ctx, cancel: cancel}
	var work groupMembershipWork
	got, _, err := planGroupMembership(during, GroupCommonOption{Type: "select", Use: []string{"p"}}, c, &work)
	if got != nil || !errors.Is(err, context.Canceled) || during.checks != 5 {
		t.Fatalf("emission cancellation: %v %v %d", got, err, during.checks)
	}
	// Two individually supported groups share the wrapper's counter. The small
	// AST has many repeated references to one immutable order; no giant tree or
	// payload is necessary to exercise provider fanout exhaustion.
	var use strings.Builder
	for i := 0; i < 600; i++ {
		if i > 0 {
			use.WriteString(",")
		}
		use.WriteString("p")
	}
	order := make([]string, 100)
	for i := range order {
		order[i] = fmt.Sprintf("leaf-%d", i)
	}
	fake := &VerifiedAssets{providerOrder: map[string][]string{"p": order}}
	seq := field(optionNode(t, "groups: [{name: g, type: select, use: ["+use.String()+"]}, {name: h, type: select, use: ["+use.String()+"]}]"), "groups")
	before, _ := encode(seq)
	if err := checkGroupMemberships(context.Background(), seq, nil, map[string]bool{"g": true, "h": true}, map[string]bool{"p": true}, fake); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("wrapper did not share provider budget", err)
	}
	after, _ := encode(seq)
	if !bytes.Equal(before, after) {
		t.Fatal("wrapper modified AST")
	}
	// A single copy succeeds with the same evidence and work per group.
	one := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: seq.Content[:1]}
	if err := checkGroupMemberships(context.Background(), one, nil, map[string]bool{"g": true}, map[string]bool{"p": true}, fake); err != nil {
		t.Fatal("single group unexpectedly exceeded budget", err)
	}
}

func TestPinnedProviderMembershipIntegrationGraphGuards(t *testing.T) {
	for _, fields := range []string{"use: [p, p]", "proxies: [static-z], include-all-providers: true, use: [missing]", "include-all: true, use: [missing]", "include-all-proxies: true, use: [p]"} {
		r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", fields)
		proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
		if err != nil {
			t.Fatal(err)
		}
		if err := proof.CheckTransaction(context.Background(), r, pins); err != nil {
			t.Fatal(fields, err)
		}
	}
	for _, fields := range []string{"proxies: [missing], use: [p], filter: a", "proxies: [g], use: [p], exclude-filter: a", "use: [p], empty-fallback: a", "use: [p], empty-fallback: g"} {
		r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", fields)
		proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
		if err != nil {
			t.Fatal(err)
		}
		if err := proof.CheckTransaction(context.Background(), r, pins); err == nil {
			t.Fatal("provider membership bypassed graph/fallback fence", fields)
		}
	}
}

// Counts context observations deterministically; cancellation before a later
// decode/collection must win over an intentionally invalid next mapping.
type membershipRawCancelContext struct {
	context.Context
	checks, cancelAt int
}

func (c *membershipRawCancelContext) Err() error {
	c.checks++
	if c.cancelAt != 0 && c.checks >= c.cancelAt {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestMembershipRawPreflightBeforeDecode(t *testing.T) {
	// The syntax tree itself remains within the global MaxTreeNodes cap. Its raw
	// use references require an additional charge that exhausts the membership
	// budget across the two groups, before either option map is decoded.
	raw := "groups: [{name: g, type: select, use: [" + strings.Repeat("p,", 26000) + "]}, {name: h, type: select, use: [" + strings.Repeat("p,", 26000) + "]}]"
	seq := field(optionNode(t, raw), "groups")
	before, _ := encode(seq)
	// A deliberately bad first option would fail during option decoding if the
	// aggregate raw preflight did not run ahead of all group map decodes.
	field(seq.Content[0], "name").Kind = yaml.SequenceNode
	field(seq.Content[0], "name").Tag = "!!seq"
	if err := checkGroupMemberships(context.Background(), seq, nil, nil, map[string]bool{"p": true}, nil); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("raw reference budget did not precede decode", err)
	}
	field(seq.Content[0], "name").Kind = yaml.ScalarNode
	field(seq.Content[0], "name").Tag = "!!str"
	after, _ := encode(seq)
	if !bytes.Equal(before, after) {
		t.Fatal("preflight modified AST")
	}
	// On the reference entrypoint preflight also precedes checkGroupOptions,
	// whose earlier decode used to materialize the same slices first.
	config := []byte("proxies: []\nproxy-groups: " + strings.TrimPrefix(raw, "groups: ") + "\n")
	config = bytes.Replace(config, []byte("name: g"), []byte("name: []"), 1)
	if err := checkReferences(context.Background(), config); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("reference path decoded before preflight", err)
	}
	first := optionNode(t, "g: {name: g, type: select, proxies: [DIRECT]}")
	first = field(first, "g")
	counter := &membershipRawCancelContext{Context: context.Background()}
	var work groupMembershipWork
	if err := preflightMembershipTree(counter, first, 1, &work); err != nil {
		t.Fatal(err)
	}
	// Root check plus first-subtree observations, then cancel at the next raw
	// subtree, whose invalid option would otherwise produce a decode error.
	second := optionNode(t, "g: {name: h, type: select, proxies: [{bad: mapping}]}")
	second = field(second, "g")
	both := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{first, second}}
	cancelCtx := &membershipRawCancelContext{Context: context.Background(), cancelAt: counter.checks + 2}
	if err := checkGroupMemberships(cancelCtx, both, nil, nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not precede next decode", err)
	}
}

func TestMembershipProviderCatalogPreflightAndCancellation(t *testing.T) {
	node := field(optionNode(t, "providers: {p: {type: file, path: /never-open/p}, q: {type: file, path: /never-open/q}}"), "providers")
	var rawWork groupMembershipWork
	counter := &membershipRawCancelContext{Context: context.Background()}
	if err := preflightMembershipTree(counter, node, 0, &rawWork); err != nil {
		t.Fatal(err)
	}
	// The raw declaration fits, but key accounting must fail BEFORE the map is
	// allocated/populated. No partial catalog may escape either failure path.
	work := groupMembershipWork(MaxTreeNodes - int(rawWork) - 1)
	if got, err := collectMembershipProviders(context.Background(), node, &work); err == nil || got != nil {
		t.Fatal("provider key preflight missed", got, err)
	}
	// Cancel at provider preflight entry, before raw collection/allocation.
	ctx := &membershipRawCancelContext{Context: context.Background(), cancelAt: 2}
	work = 0
	if got, err := collectMembershipProviders(ctx, node, &work); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("provider preflight cancellation ignored", got, err)
	}
	// Account for initial spend, complete raw scan and key spend, then cancel
	// exactly at the second insertion. No partially populated catalog escapes.
	ctx = &membershipRawCancelContext{Context: context.Background(), cancelAt: counter.checks + 4}
	work = 0
	if got, err := collectMembershipProviders(ctx, node, &work); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("provider insertion cancellation ignored", got, err)
	}
	work = 0
	if got, err := collectMembershipProviders(context.Background(), node, &work); err != nil || !reflect.DeepEqual(got, map[string]bool{"p": true, "q": true}) {
		t.Fatal("provider catalog changed", got, err)
	}
	// Raw group/reference preflight and provider key collection use one shared
	// allowance rather than resetting when a later catalog is encountered.
	seq := field(optionNode(t, "groups: [{name: g, type: select, use: [p]}]"), "groups")
	work = 0
	if err := preflightMembershipTree(context.Background(), seq, 0, &work); err != nil {
		t.Fatal(err)
	}
	work += groupMembershipWork(MaxTreeNodes - int(work) - 1)
	if got, err := collectMembershipProviders(context.Background(), node, &work); err == nil || got != nil {
		t.Fatal("provider collection reset shared budget", got, err)
	}
}
