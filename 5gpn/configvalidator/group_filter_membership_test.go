package configvalidator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Source-derived fixture oracle only: no runtime adapter/group/provider or
// config constructors are imported or executed by these tests.
func TestBoundedFilterMembershipSourceSemantics(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	c := providerMembershipCatalog(proof)
	for _, tc := range []struct {
		name string
		o    GroupCommonOption
		want []string
	}{
		{"explicit-compatible-bypasses-positive", GroupCommonOption{Proxies: []string{"static-z", "static-z"}, Filter: "absent"}, []string{"static-z", "static-z"}},
		{"single-provider-filter-order", GroupCommonOption{Use: []string{"p"}, Filter: "a`z"}, []string{"a", "z"}},
		{"provider-repeats-preserved-single-filter", GroupCommonOption{Use: []string{"p", "p"}, Filter: "."}, []string{"z", "a", "z", "a"}},
		{"multi-provider-global-reorder-dedup-and-unmatched-tail", GroupCommonOption{Proxies: []string{"static-z", "static-z", "DIRECT"}, Use: []string{"z-provider", "p", "p"}, Filter: "^a$`z"}, []string{"a", "static-z", "z", "DIRECT"}},
		{"compatible-only-keeps-include-all-overlap-duplicates", GroupCommonOption{IncludeAllProxies: true, Filter: "static`z"}, []string{"static-a", "static-z", "static-z"}},
		{"include-all-replaces-use-and-global-order", GroupCommonOption{IncludeAll: true, Use: []string{"missing"}, Filter: "^a$`^z$"}, []string{"a", "z"}},
		{"empty-part-matches-all", GroupCommonOption{Use: []string{"p"}, Filter: "absent`"}, []string{"z", "a"}},
		{"case-sensitive", GroupCommonOption{Use: []string{"p"}, Filter: "Z"}, []string{"COMPATIBLE"}},
		{"inline-ignore-case", GroupCommonOption{Use: []string{"p"}, Filter: "(?i)Z"}, []string{"z"}},
		{"negative-after-compatible-and-provider", GroupCommonOption{Proxies: []string{"static-z"}, Use: []string{"p"}, ExcludeFilter: "z"}, []string{"a"}},
		{"negative-split", GroupCommonOption{Proxies: []string{"static-z"}, Use: []string{"p"}, ExcludeFilter: "^a$`z"}, []string{"COMPATIBLE"}},
		{"negative-empty-part-removes-all", GroupCommonOption{Proxies: []string{"static-z"}, ExcludeFilter: "absent`", EmptyFallback: "static-a"}, []string{"static-a"}},
		{"include-all-initial-fallback-then-negative-final-fallback", GroupCommonOption{IncludeAllProxies: true, Filter: "absent", ExcludeFilter: ".", EmptyFallback: "static-a"}, []string{"static-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.o
			o.Name, o.Type = "g", "select"
			before, _ := encodeOptionForFilterTest(o)
			var work groupMembershipWork
			got, supported, err := planGroupMembership(context.Background(), o, c, &work)
			if err != nil || !supported || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got=%v supported=%v err=%v want=%v", got, supported, err, tc.want)
			}
			after, _ := encodeOptionForFilterTest(o)
			if !bytes.Equal(before, after) {
				t.Fatal("caller options mutated")
			}
			got[0] = "caller-output-mutation"
			if !reflect.DeepEqual(proof.providerOrder["p"], []string{"z", "a"}) {
				t.Fatal("snapshot alias escaped")
			}
		})
	}
}

func TestBoundedFilterMembershipFourTypesAndEvaluationCancellation(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	c := providerMembershipCatalog(proof)
	for _, typ := range []string{"select", "url-test", "fallback", "load-balance"} {
		o := GroupCommonOption{Type: typ, Use: []string{"p"}, Filter: "a`z", ExcludeFilter: "z"}
		var work groupMembershipWork
		counter := &membershipRawCancelContext{Context: context.Background()}
		if got, supported, err := planGroupMembership(counter, o, c, &work); err != nil || !supported || !reflect.DeepEqual(got, []string{"a"}) {
			t.Fatalf("%s: %v %v %v", typ, got, supported, err)
		}
		// Cancel on every late guard, including during/after matches and emission.
		// No goroutine races, sleeps, timeout clock or runtime constructors needed.
		for stop := counter.checks - 8; stop <= counter.checks; stop++ {
			work = 0
			canceled := &membershipRawCancelContext{Context: context.Background(), cancelAt: stop}
			if got, _, err := planGroupMembership(canceled, o, c, &work); got != nil || !errors.Is(err, context.Canceled) {
				t.Fatalf("late cancellation at %d/%d: %v %v", stop, counter.checks, got, err)
			}
		}
	}
}

func encodeOptionForFilterTest(o GroupCommonOption) ([]byte, error) {
	// JSON is used only to detect option mutation; no runtime schema constructor.
	return json.Marshal(o)
}

func TestBoundedFilterMembershipBuiltinTypesAndUnknown(t *testing.T) {
	for _, tc := range []struct {
		filter string
		want   []string
	}{
		{"direct|rejectdrop|passrule", []string{"REJECT", "COMPATIBLE", "PASS"}},
		{"reject-drop|pass-rule", []string{"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE"}},
		{" Direct", []string{"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE"}},
		{"DIRECT|REJECT|RejectDrop|Compatible|PASS|PassRule", []string{"COMPATIBLE"}},
	} {
		o := GroupCommonOption{Type: "select", Proxies: []string{"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE"}, ExcludeType: tc.filter}
		var work groupMembershipWork
		got, supported, err := planGroupMembership(context.Background(), o, groupMembershipCatalog{}, &work)
		if err != nil || !supported || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("type=%s: %v %v %v", tc.filter, got, supported, err)
		}
	}
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "use: [p]")
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	c := providerMembershipCatalog(proof)
	for _, o := range []GroupCommonOption{
		{Proxies: []string{"static-z"}, ExcludeType: "http"},
		{Use: []string{"p"}, ExcludeType: "Socks5"},
		{Proxies: []string{"g"}, ExcludeType: "Selector"},
		{Proxies: []string{"DIRECT"}, Filter: "(a+)+$"},
		{Proxies: []string{"DIRECT"}, Filter: "(?=D)D"},
		{Proxies: []string{"DIRECT"}, ExcludeFilter: "a.*"},
		{Proxies: []string{"DIRECT"}, Filter: "["}, // schema gate diagnoses syntax
		{Proxies: []string{"DIRECT"}, Filter: strings.Repeat("x", maxMembershipFilterBytes+1)},
	} {
		o.Type = "select"
		var work groupMembershipWork
		if got, supported, err := planGroupMembership(context.Background(), o, c, &work); err != nil || supported || got != nil {
			t.Fatalf("unproven profile escaped: %v %v %v", got, supported, err)
		}
	}
	c.assets = nil
	var work groupMembershipWork
	if got, supported, err := planGroupMembership(context.Background(), GroupCommonOption{Type: "select", Use: []string{"p"}, Filter: "z"}, c, &work); err != nil || supported || got != nil {
		t.Fatal("missing provider evidence inferred")
	}
	for _, fields := range []string{"proxies: [static-z], filter: '['", "proxies: [static-z], exclude-filter: '(secret-sentinel'"} {
		r, _, _, _, _ := providerMembershipFixture(t, "select", fields)
		err := checkReferences(context.Background(), r.Candidate)
		if err == nil || strings.Contains(err.Error(), "sentinel") {
			t.Fatal("malformed expression not rejected with sanitized error")
		}
	}
}

func TestBoundedFilterMembershipBudgetsCancellationAndCoverage(t *testing.T) {
	c := groupMembershipCatalog{static: map[string]bool{"a": true}, staticOrder: []string{"a"}}
	o := GroupCommonOption{Type: "select", Proxies: []string{"a"}, ExcludeFilter: "z"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var work groupMembershipWork
	if got, _, err := planGroupMembership(ctx, o, c, &work); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("pre-cancel ignored")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	mid := &cancelOnFirstErrContext{Context: ctx, cancel: cancel}
	work = 0
	if got, _, err := planGroupMembership(mid, o, c, &work); got != nil || !errors.Is(err, context.Canceled) || work == 0 {
		t.Fatal("mid-preflight cancel ignored")
	}
	work = MaxTreeNodes - 10
	if got, _, err := planGroupMembership(context.Background(), o, c, &work); got != nil || err == nil {
		t.Fatal("cumulative budget ignored")
	}
	for _, bad := range []GroupCommonOption{
		{Type: "select", Proxies: []string{"a"}, Filter: strings.Repeat("x", MaxGroupRegexBytes+1)},
		{Type: "select", Proxies: []string{strings.Repeat("x", MaxNameBytes+1)}, ExcludeFilter: "z"},
		{Type: "select", Proxies: []string{"a"}, ExcludeType: strings.Repeat("x", maxMembershipFilterBytes+1)},
	} {
		work = 0
		if got, _, err := planGroupMembership(context.Background(), bad, c, &work); got != nil || err == nil {
			t.Fatal("size budget ignored")
		}
	}
	names := make([]string, MaxStaticNodes)
	for i := range names {
		names[i] = "a"
	}
	work = 0
	if got, _, err := planGroupMembership(context.Background(), GroupCommonOption{Type: "select", Proxies: names, ExcludeFilter: strings.Repeat("z", maxMembershipFilterBytes)}, c, &work); got != nil || err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("regex scan work not rejected before matching")
	}
	// Repeat many tiny valid groups against the same shared counter.
	work = 0
	for i := 0; i < MaxTreeNodes; i++ {
		if got, _, err := planGroupMembership(context.Background(), o, c, &work); err != nil {
			if got != nil || i == 0 {
				t.Fatal("partial/corrupt cumulative failure")
			}
			break
		}
		if i == MaxTreeNodes-1 {
			t.Fatal("aggregate budget ignored")
		}
	}
	for _, fields := range []string{"proxies: [static-z], filter: static", "proxies: [static-z], exclude-filter: absent", "proxies: [DIRECT], exclude-type: Direct", "use: [p], filter: z"} {
		r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", fields)
		proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
		if err != nil {
			t.Fatal(err)
		}
		var coverage membershipCoverage
		if err := proof.checkTransactionCoverage(context.Background(), r, pins, &coverage); err != nil || coverage != (membershipCoverage{1, 1, 0}) {
			t.Fatalf("coverage=%+v err=%v", coverage, err)
		}
		if v, err := ValidateWithAssets(context.Background(), r, snapshot, pins); err == nil || v.Approved || !strings.Contains(err.Error(), "no approval issued") {
			t.Fatal("filtered necessary checks approved")
		}
	}
}

// Extra whole-file source pins preserve the preexisting exact declaration
// inventory unchanged, and fence builtin enum strings and promoted Type methods.
func TestBoundedFilterMembershipSupplementalSourceFence(t *testing.T) {
	pins := map[string]string{
		"constant/adapters.go":       "eecc4b0c235ad2f852c20a4d9ec40461a9f456faaa10a209c0cde405bfd68931",
		"adapter/outbound/base.go":   "8398bf52ee15e2d54d0e2ceb5c12a700ad1aba43cc34af309c24fe4bff870f3e",
		"adapter/outbound/direct.go": "ede6e101653d139750b23a8ed698be3c7791845eefccfbc93945f79830b770cb",
		"adapter/outbound/reject.go": "a770352925769f858b7849d1082e8b7004d492dd47f7d5925798323a7e14b62d",
		"adapter/adapter.go":         "0a0524f342ff1672fdb94ad675d176d069b1f6e16ddfe462ece2f55b9e10212c",
	}
	for path, pin := range pins {
		raw, err := os.ReadFile("../../" + path)
		if err != nil || digest(raw) != pin {
			t.Fatalf("builtin type source drift %s", path)
		}
		changed := append(append([]byte(nil), raw...), '\n')
		if digest(changed) == pin {
			t.Fatal("negative source control failed")
		}
	}
	TestPinnedGroupMembershipSourceParity(t)
}

// This is supplemental syscall-filter execution, never production sandbox,
// mount/image/FD admission. Pure-Go Linux only; cgo/race explicitly skips it.
func TestBoundedFilterMembershipSealed(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || !staticWorker {
		t.Skip("sealed filter test requires supported static Linux worker")
	}
	if os.Getenv("FIVEGPN_SEALED_GROUP_FILTER") == "1" {
		r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "proxies: [static-z], use: [z-provider, p, p], filter: '^a$`z', exclude-filter: tail")
		if err := sealWorker(); err != nil {
			os.Exit(80)
		}
		proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
		if err != nil {
			os.Exit(81)
		}
		var work groupMembershipWork
		got, supported, err := planGroupMembership(context.Background(), GroupCommonOption{Name: "g", Type: "select", Proxies: []string{"static-z"}, Use: []string{"z-provider", "p", "p"}, Filter: "^a$`z", ExcludeFilter: "tail"}, providerMembershipCatalog(proof), &work)
		if err != nil || !supported || !reflect.DeepEqual(got, []string{"a", "static-z", "z"}) {
			os.Exit(82)
		}
		if v, err := ValidateWithAssets(context.Background(), r, snapshot, pins); err == nil || v.Approved {
			os.Exit(83)
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBoundedFilterMembershipSealed$", "-test.count=1")
	cmd.Env = append(os.Environ(), "FIVEGPN_SEALED_GROUP_FILTER=1")
	if err := cmd.Run(); err != nil {
		t.Fatalf("sealed filter membership failed: %v", err)
	}
}
