package configwriter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Entirely synthetic; no deployment paths, snapshots or real credentials.
const fixture = `secret: synthetic-controller-secret
external-controller: 127.0.0.1:9090
tls:
  certificate: /synthetic/do-not-open-cert
  private-key: /synthetic/do-not-open-key
proxy-providers:
  fixture-provider:
    type: file
    path: /synthetic/do-not-open-provider
proxies:
  - name: alpha
    type: ss
    server: example.invalid
    port: 443
    password: synthetic-inline-password
    dialer-proxy: beta
    plugin-opts:
      mode: websocket
      unknown-field: [one, {two: true}]
    future-field:
      credential: synthetic-future-secret
  - name: beta
    type: trojan
    password: synthetic-beta-password
proxy-groups:
  - name: Proxies
    type: select
    proxies: [alpha, beta]
    use: [fixture-provider]
    future-group: {preserve: true}
  - name: Other
    type: select
    proxies: [beta]
rules:
  - DOMAIN,guard.invalid,DIRECT
  - MATCH,beta
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,beta,no-resolve
future-top: {preserve: [1, true, null]}
`
const replacement = `name: alpha
type: ss
server: changed.invalid
port: 8443
password: synthetic-updated-password
uuid: synthetic-uuid
private-key: synthetic-inline-key
certificate: /synthetic/do-not-open
plugin: /synthetic/do-not-execute
dialer-proxy: beta
ws-opts:
  headers: {Authorization: synthetic-header}
future-field: {provider: fixture-provider, nested: [1, true, {secret: synthetic-secret}]}
`

func prepare(t *testing.T, op Operation) *Plan {
	t.Helper()
	rev, fallback := Revisions([]byte(fixture))
	if _, ok := op.(SetFallback); ok {
		rev = fallback
	}
	p, err := Prepare([]byte(fixture), rev, op)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExactOperationsAndProtectedTree(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   Operation
	}{
		{"import", Import{Nodes: []byte("proxies: [{name: gamma, type: http, password: synthetic-gamma}]\n")}},
		{"update", Update{Name: "alpha", Node: []byte(replacement)}},
		{"delete", Delete{Name: "alpha"}},
		{"fallback", SetFallback{Group: "alpha"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := prepare(t, tc.op)
			if err := VerifyDelta([]byte(fixture), p.Candidate(), tc.op); err != nil {
				t.Fatal(err)
			}
			for _, mutation := range []struct{ old, new string }{
				{"synthetic-controller-secret", "tampered-controller"},
				{"/synthetic/do-not-open-key", "/synthetic/evil-key"},
				{"fixture-provider:\n", "evil-provider:\n"},
				{"DOMAIN,guard.invalid,DIRECT", "DOMAIN,guard.invalid,alpha"},
				{"future-group:", "changed-group:"},
				{"future-top:", "changed-top:"},
			} {
				tampered := bytes.Replace(p.Candidate(), []byte(mutation.old), []byte(mutation.new), 1)
				if bytes.Equal(tampered, p.Candidate()) {
					t.Fatalf("missing mutation target %q", mutation.old)
				}
				if err := VerifyDelta([]byte(fixture), tampered, tc.op); err == nil {
					t.Fatalf("accepted protected mutation %q", mutation.old)
				}
			}
		})
	}
}

func TestUnknownFieldsCredentialsAndReferencesRoundTrip(t *testing.T) {
	p := prepare(t, Update{Name: "alpha", Node: []byte(replacement)})
	doc, err := parse(p.Candidate(), MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := parse([]byte(replacement), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	proxies := value(doc.Content[0], "proxies")
	if !equal(proxies.Content[0], payload.Content[0]) {
		t.Fatal("replacement lost nested fields or credentials")
	}
	before, _ := parse([]byte(fixture), MaxConfigBytes)
	if !equal(value(before.Content[0], "proxies").Content[1], proxies.Content[1]) {
		t.Fatal("unchanged credential-bearing node changed")
	}
	for _, key := range []string{"proxy-providers", "proxy-groups", "secret", "tls", "rules", "future-top"} {
		if !equal(value(before.Content[0], key), value(doc.Content[0], key)) {
			t.Fatalf("changed %s", key)
		}
	}
	for _, s := range []string{"synthetic-updated-password", "synthetic-inline-key", "synthetic-header", "synthetic-secret", "fixture-provider", "dialer-proxy"} {
		if !bytes.Contains(p.Candidate(), []byte(s)) {
			t.Fatalf("stripped %s", s)
		}
	}
}

func TestRejectRenameWrappersAndProhibitedNodes(t *testing.T) {
	rev, _ := Revisions([]byte(fixture))
	for _, op := range []Operation{
		Update{Name: "alpha", Node: []byte("name: renamed\ntype: ss\n")},
		Update{Name: "missing", Node: []byte(replacement)},
		Import{Nodes: []byte("proxies: [{name: gamma, type: http}]\nsecret: replaced\n")},
		Import{Nodes: []byte("proxies: [{name: alpha, type: http}]\n")},
		Import{Nodes: []byte("proxies: [{name: Other, type: http}]\n")},
		Import{Nodes: []byte("proxies: [{name: gamma, type: wireguard}]\n")},
		Update{Name: "alpha", Node: []byte("name: alpha\ntype: ss\nsmux: {protocol: h2mux}\n")},
		Delete{Name: "beta"}, // referenced by alpha, Other and rules
		nil,
	} {
		if _, err := Prepare([]byte(fixture), rev, op); err == nil {
			t.Fatalf("accepted %#v", op)
		}
	}
}

func TestFallbackHistoricalLeafOnlyAndSuffix(t *testing.T) {
	p := prepare(t, SetFallback{Group: "alpha"})
	next := string(p.Candidate())
	if !strings.Contains(next, "MATCH,alpha,no-resolve") || !strings.Contains(next, "MATCH,beta\n") {
		t.Fatal("MATCH suffix or earlier MATCH changed")
	}
	_, rev := Revisions([]byte(fixture))
	for _, target := range []string{"DIRECT", "REJECT", "PASS", "GLOBAL", "Proxies", "Other", "missing-provider-leaf", "alpha,DIRECT", "alpha\nrules:", " alpha"} {
		if _, err := Prepare([]byte(fixture), rev, SetFallback{Group: target}); err == nil {
			t.Fatalf("accepted fallback %q", target)
		}
	}
	for _, typ := range []string{"direct", "select", "fallback", "url-test", "load-balance", "relay", "dns", "reject", "future-unknown"} {
		raw := bytes.Replace([]byte(fixture), []byte("type: ss"), []byte("type: "+typ), 1)
		_, r := Revisions(raw)
		if _, err := Prepare(raw, r, SetFallback{Group: "alpha"}); err == nil {
			t.Fatalf("accepted type %s", typ)
		}
	}
}

func TestFallbackSelectableLegacyTypesAndDNSName(t *testing.T) {
	for _, typ := range []string{"wireguard", "openvpn", "tailscale", "zerotier", "http"} {
		t.Run(typ, func(t *testing.T) {
			raw := []byte(fmt.Sprintf("proxies: [{name: DNS, type: %s}]\nproxy-groups: []\nrules: [\"MATCH,DNS\"]\n", typ))
			_, rev := Revisions(raw)
			if _, err := Prepare(raw, rev, SetFallback{Group: "DNS"}); err != nil {
				t.Fatalf("expected selectable existing concrete leaf %s named DNS: %v", typ, err)
			}
		})
	}

	rev, _ := Revisions([]byte(fixture))
	if _, err := Prepare([]byte(fixture), rev, Import{Nodes: []byte("proxies: [{name: DNS, type: http}]\n")}); err != nil {
		t.Fatalf("expected import of a concrete proxy named DNS: %v", err)
	}

	baseline := []byte("proxies: [{name: DNS, type: http}, {name: beta, type: http}]\nproxy-groups: [{name: Proxies, type: select, proxies: [DNS, beta]}]\nrules: [\"MATCH,beta\"]\n")
	nodeRevision, _ := Revisions(baseline)
	if _, err := Prepare(baseline, nodeRevision, Update{Name: "beta", Node: []byte("name: beta\ntype: http\nserver: changed.invalid\n")}); err != nil {
		t.Fatalf("unrelated update should preserve an existing proxy named DNS: %v", err)
	}
}

func TestFallbackStaticNodeBudget(t *testing.T) {
	for _, count := range []int{MaxStaticNodes, MaxStaticNodes + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var b strings.Builder
			b.WriteString("proxies:\n")
			for i := 0; i < count; i++ {
				fmt.Fprintf(&b, "  - {name: n%d, type: http}\n", i)
			}
			b.WriteString("proxy-groups: []\nrules: [\"MATCH,n0\"]\n")
			raw := []byte(b.String())
			_, rev := Revisions(raw)
			_, err := Prepare(raw, rev, SetFallback{Group: "n0"})
			if count == MaxStaticNodes && err != nil {
				t.Fatalf("accepted budget boundary should pass: %v", err)
			}
			if count > MaxStaticNodes && err == nil {
				t.Fatal("fallback exceeded static-node budget")
			}
		})
	}
}

func TestRejectHostileYAML(t *testing.T) {
	cases := []string{
		"a: &x {secret: value}\nb: *x\n",
		"a: &x value\n",
		"a: {<<: {b: c}}\n",
		"a: !custom value\n",
		"a: !!binary YQ==\n",
		"a: 1\na: 2\n",
		"a: {b: 1, b: 2}\n",
		"? [a, b]\n: value\n",
		"true: value\n",
		"a: one\n---\nb: two\n",
		"a: one\n...\n---\nb: two\n",
		"[one, two]\n",
		"a: [",
		"a: \xff\n",
		"",
		"a: " + strings.Repeat("[", MaxDepth) + "0" + strings.Repeat("]", MaxDepth),
		"a: " + strings.Repeat("x", MaxScalarBytes+1),
		"a: [" + strings.Repeat("0,", MaxTreeNodes) + "0]",
	}
	for i, raw := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if _, err := parse([]byte(raw), MaxConfigBytes); err == nil {
				t.Fatal("accepted hostile/over-budget YAML")
			}
		})
	}
	if _, err := parse([]byte("a: "+strings.Repeat("x", 100)), 10); err == nil {
		t.Fatal("byte budget not enforced")
	}
}

func TestHostileBaselineAndNodeFailClosed(t *testing.T) {
	for _, fragment := range []string{"anchor: &x value\n", "alias: *x\n", "custom: !tag value\n", "merge: {<<: {a: 1}}\n", "duplicate: one\nduplicate: two\n"} {
		raw := []byte(fixture + fragment)
		rev, _ := Revisions(raw)
		if _, err := Prepare(raw, rev, Update{Name: "alpha", Node: []byte(replacement)}); err == nil {
			t.Fatal("hostile baseline accepted")
		}
		rev, _ = Revisions([]byte(fixture))
		if _, err := Prepare([]byte(fixture), rev, Update{Name: "alpha", Node: []byte(replacement + fragment)}); err == nil {
			t.Fatal("hostile node accepted")
		}
	}
}

func TestRevisionFormatsAndStalePlan(t *testing.T) {
	node, fallback := Revisions([]byte(fixture))
	if len(node) != 64 || len(fallback) != 32 || fallback != node[:32] {
		t.Fatal("legacy revision formats changed")
	}
	for _, rev := range []string{"", "stale", strings.ToUpper(node), fallback} {
		if _, err := Prepare([]byte(fixture), rev, Delete{Name: "alpha"}); err == nil {
			t.Fatalf("accepted node revision %q", rev)
		}
	}
	if _, err := Prepare([]byte(fixture), node, SetFallback{Group: "alpha"}); err == nil {
		t.Fatal("fallback accepted full hash")
	}
	newer := []byte(fixture + "another: value\n")
	if _, err := Prepare(newer, node, Delete{Name: "alpha"}); err == nil {
		t.Fatal("stale baseline accepted")
	}
}

func TestIndependentDeltaRejection(t *testing.T) {
	p := prepare(t, Update{Name: "alpha", Node: []byte(replacement)})
	for _, candidate := range [][]byte{
		bytes.Replace(p.Candidate(), []byte("name: beta"), []byte("name: renamed-beta"), 1),
		bytes.Replace(p.Candidate(), []byte("[alpha, beta]"), []byte("[injected, beta]"), 1),
		append(p.Candidate(), []byte("new-root-key: true\n")...),
		[]byte(fixture),
	} {
		if err := VerifyDelta([]byte(fixture), candidate, p.op); err == nil {
			t.Fatal("accepted non-exact delta")
		}
	}
}

func TestPlanOwnsAllBytes(t *testing.T) {
	raw := []byte(fixture)
	payload := []byte(replacement)
	rev, _ := Revisions(raw)
	p, err := Prepare(raw, rev, Update{Name: "alpha", Node: payload})
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = '!'
	payload[0] = '!'
	candidate := p.Candidate()
	candidate[0] = '!'
	if err := VerifyDelta(p.baseline, p.Candidate(), p.op); err != nil {
		t.Fatal("caller mutated plan", err)
	}
}

type workerFunc func(context.Context, Binding, []byte, []byte) (Verdict, error)

func (f workerFunc) Validate(ctx context.Context, b Binding, old, next, operation []byte) (Verdict, error) {
	return f(ctx, b, old, next)
}

func TestWorkerCrashTimeoutAndInvalidVerdict(t *testing.T) {
	p := prepare(t, Update{Name: "alpha", Node: []byte(replacement)})
	for _, tc := range []struct {
		name   string
		worker Validator
		want   error
	}{
		{"absent", nil, ErrValidatorUnavailable},
		{"crash-disconnect", workerFunc(func(context.Context, Binding, []byte, []byte) (Verdict, error) {
			return Verdict{}, errors.New("EOF with synthetic secret")
		}), ErrValidatorUnavailable},
		{"invalid-verdict", workerFunc(func(context.Context, Binding, []byte, []byte) (Verdict, error) { return Verdict{}, nil }), ErrInvalidVerdict},
		{"wrong-hash", workerFunc(func(_ context.Context, b Binding, _, _ []byte) (Verdict, error) {
			b.Candidate = "wrong"
			return Verdict{b, true}, nil
		}), ErrInvalidVerdict},
		{"wrong-build", workerFunc(func(_ context.Context, b Binding, _, _ []byte) (Verdict, error) {
			b.Dialect = "untrusted"
			return Verdict{b, true}, nil
		}), ErrInvalidVerdict},
		{"rejected", workerFunc(func(_ context.Context, b Binding, _, _ []byte) (Verdict, error) { return Verdict{b, false}, nil }), ErrInvalidVerdict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.Validate(context.Background(), tc.worker, "synthetic-build"); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	worker := workerFunc(func(ctx context.Context, b Binding, _, _ []byte) (Verdict, error) {
		<-ctx.Done()
		return Verdict{b, true}, nil
	})
	if err := p.Validate(ctx, worker, "synthetic-build"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout accepted: %v", err)
	}
}

func TestAdvisoryVerdictCannotEnablePersistence(t *testing.T) {
	p := prepare(t, Update{Name: "alpha", Node: []byte(replacement)})
	worker := workerFunc(func(_ context.Context, b Binding, old, next []byte) (Verdict, error) {
		if digest(old) != b.Baseline || digest(next) != b.Candidate {
			t.Fatal("unbound input")
		}
		old[0] = '!'
		next[0] = '!'
		return Verdict{b, true}, nil
	})
	if err := p.Validate(context.Background(), worker, "synthetic-build"); err != nil {
		t.Fatal(err)
	}
	result, err := p.Commit(context.Background())
	if !errors.Is(err, ErrPersistenceUnavailable) || result.Save != NotSaved || result.Runtime != RuntimeNotAttempted || result.SavedRevision != "" {
		t.Fatalf("unsafe commit result: %+v %v", result, err)
	}
}

func TestConcurrentPlansHaveNoWriterOrIOFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic.yaml")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rev, _ := Revisions([]byte(fixture))
			p, err := Prepare([]byte(fixture), rev, Update{Name: "alpha", Node: []byte(replacement)})
			if err != nil {
				t.Error(err)
				return
			}
			result, err := p.Commit(context.Background())
			if !errors.Is(err, ErrPersistenceUnavailable) || result.Save != NotSaved {
				t.Errorf("unexpected commit: %+v %v", result, err)
			}
		}()
	}
	wg.Wait()
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, []byte(fixture)) {
		t.Fatal("filesystem changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("created lock/backup/temp")
	}
	// This proves NO persistence under concurrency, not lock/CAS correctness.
}

func FuzzPrepareNeverEscapesScope(f *testing.F) {
	for _, seed := range []string{replacement, "name: alpha\ntype: ss\na: &x [*x]\n", "name: renamed\ntype: http\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		rev, _ := Revisions([]byte(fixture))
		op := Update{Name: "alpha", Node: payload}
		p, err := Prepare([]byte(fixture), rev, op)
		if err != nil {
			return
		}
		if err := VerifyDelta([]byte(fixture), p.Candidate(), op); err != nil {
			t.Fatal(err)
		}
		before, _ := parse([]byte(fixture), MaxConfigBytes)
		after, err := parse(p.Candidate(), MaxConfigBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"secret", "tls", "rules", "proxy-groups", "proxy-providers", "future-top"} {
			if !equal(value(before.Content[0], key), value(after.Content[0], key)) {
				t.Fatalf("escaped node scope: %s", key)
			}
		}
	})
}
