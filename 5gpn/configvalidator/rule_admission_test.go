package configvalidator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/dlclark/regexp2"
)

// Source-only constructor differential fence: these are normalized complete
// function declarations, not runtime imports or executed runtime constructors.
// Any pinned parser/constructor drift requires an explicit review of fixtures
// and the mirror. Loading rules/common would initialize its wider runtime graph.
func TestPinnedRuleAdmissionSourceParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/rule_admission_source.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshots map[string]map[string]string
	if err := json.Unmarshal(raw, &snapshots); err != nil {
		t.Fatal(err)
	}
	if len(snapshots) < 15 {
		t.Fatal("incomplete constructor source fence")
	}
	for path, expected := range snapshots {
		source, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(expected, normalizedRuleSource(t, source, expected)) {
			t.Errorf("pinned rule constructor/parser drift in %s; review bounded mirror and fixtures", path)
		}
	}
	// Prove this fence notices constructor changes rather than merely parsing.
	path := "rules/common/ipcidr.go"
	source, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(source, []byte("netip.ParsePrefix(s)"), []byte("netip.ParsePrefix(\"0.0.0.0/0\")"), 1)
	if bytes.Equal(source, changed) || reflect.DeepEqual(snapshots[path], normalizedRuleSource(t, changed, snapshots[path])) {
		t.Fatal("constructor drift fence failed negative control")
	}
}

func normalizedRuleSource(t *testing.T, source []byte, wanted map[string]string) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "source.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		key := fn.Name.Name
		if fn.Recv != nil {
			var b bytes.Buffer
			if err := format.Node(&b, token.NewFileSet(), fn.Recv.List[0].Type); err != nil {
				t.Fatal(err)
			}
			key = b.String() + "." + key
		}
		if _, ok := wanted[key]; !ok {
			continue
		}
		var b bytes.Buffer
		if err := format.Node(&b, token.NewFileSet(), fn); err != nil {
			t.Fatal(err)
		}
		found[key] = b.String()
	}
	return found
}

func TestRuleTargetAndParameterPositions(t *testing.T) {
	for _, tc := range []struct {
		raw                   string
		target                bool
		typ, payload, adapter string
		params                []string
	}{
		{" domain ,EXAMPLE.INVALID,alpha,src,unknown ", true, "DOMAIN", "EXAMPLE.INVALID", "alpha", []string{"src", "unknown"}},
		{"IP-CIDR,192.0.2.7/24,src,no-resolve,UNKNOWN", false, "IP-CIDR", "192.0.2.7/24", "", []string{"src", "no-resolve", "UNKNOWN"}},
		{"IP-CIDR,192.0.2.7/24,alpha,src", true, "IP-CIDR", "192.0.2.7/24", "alpha", []string{"src"}},
		{"DOMAIN-REGEX,^(a,b){1,2}$,alpha", true, "DOMAIN-REGEX", "^(a,b){1,2}$", "alpha", nil},
		{"DOMAIN-REGEX,^(a,b){1,2}$,alpha", false, "DOMAIN-REGEX", "^(a,b){1,2}$,alpha", "", nil},
		{"DOMAIN-REGEX,x", true, "DOMAIN-REGEX", "", "x", nil},
		{"MATCH,alpha,ignored", true, "MATCH", "", "alpha", nil},
		{"\tDOMAIN,x,alpha", true, "\tDOMAIN", "x", "alpha", nil},
		{"DOMAIN", false, "DOMAIN", "", "", nil},
	} {
		typ, payload, target, params := splitRuleParams(tc.raw, tc.target)
		if typ != tc.typ || payload != tc.payload || target != tc.adapter || !reflect.DeepEqual(params, tc.params) {
			t.Fatalf("token placement differs for %q: %q %q %q %#v", tc.raw, typ, payload, target, params)
		}
	}
	for _, tc := range []struct {
		p              []string
		src, noResolve bool
	}{
		{[]string{"src"}, true, true}, {[]string{"no-resolve"}, false, true}, {[]string{"SRC", "NO-RESOLVE", "unknown"}, false, false},
		{[]string{"src", "src"}, true, true},
	} {
		src, noResolve := ruleParams(tc.p)
		if src != tc.src || noResolve != tc.noResolve {
			t.Fatal("parameter flags differ")
		}
	}
}

func TestStaticDomainIPAdmissionDifferential(t *testing.T) {
	// Source-fenced constructors DOMAIN/SUFFIX/KEYWORD/WILDCARD accept arbitrary
	// nonempty text; do not impose DNS validity or wildcard matching semantics.
	for _, typ := range []string{"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"} {
		for _, payload := range []string{"EXAMPLE.INVALID", "bad..domain", "[", "a/b", "☃.invalid", " spaced "} {
			if err := checkClassicalRule(context.Background(), typ+","+payload, newRuleWork()); err != nil {
				t.Fatalf("%s: %v", typ, err)
			}
		}
	}
	for _, typ := range []string{"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX"} {
		for _, payload := range []string{"192.0.2.7/24", "192.0.2.7/0", "::ffff:192.0.2.7/120", "2001:db8::1/32", "192.0.2.0/33", "2001:db8::/129", "fe80::1%eth0/64", "192.0.2.1", "example.invalid/24"} {
			_, expected := netip.ParsePrefix(payload) // the exact source-fenced constructor primitive
			for _, suffix := range []string{"", ",src", ",no-resolve", ",UNKNOWN"} {
				err := checkClassicalRule(context.Background(), typ+","+payload+suffix, newRuleWork())
				if (err == nil) != (expected == nil) {
					t.Fatalf("%s/%s: %v", typ, payload, err)
				}
			}
		}
	}
	for _, typ := range []string{"DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"} {
		for _, pattern := range []string{"(?<=example)invalid", `^(a+)\1$`, "^(a,b){1,2}$", "(?i)MixedCase", "[", "(", "x{2,1}"} {
			_, expected := regexp2.Compile(pattern, regexp2.IgnoreCase)
			err := checkClassicalRule(context.Background(), typ+","+pattern, newRuleWork())
			if (err == nil) != (expected == nil) {
				t.Fatalf("%s regex admission differs", typ)
			}
		}
	}
}

func TestClassicalStaticSubsetAndNestedModes(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"DOMAIN,example.invalid,not-a-target", true},
		{"IP-CIDR,192.0.2.7/24,src,no-resolve", true},
		{"AND,((NETWORK,TCP),(IP-CIDR,192.0.2.7/24,src))", true},
		{"OR,((NOT,((DOMAIN,example.invalid))),(DOMAIN-REGEX,^(a,b){1,2}$))", true},
		{"AND,((DOMAIN,example.invalid,ignored-target))", true},
		{"AND,()", true}, {"NOT,(NETWORK,TCP)", false},
		{"AND,((IP-CIDR,bad))", false}, {"MATCH,alpha", false}, {"RULE-SET,rp", false},
		{"AND,((RULE-SET,rp))", false}, {"AND,((MATCH,alpha))", false},
		{"SUB-RULE,(NETWORK,TCP),s", false}, {"GEOIP,CN", false}, {"GEOSITE,CN", false},
		{"IP-ASN,123", false}, {"UID,1000", false}, {"DOMAIN,", false}, {"UNKNOWN,x", false},
	} {
		err := checkClassicalRule(context.Background(), tc.raw, newRuleWork())
		if (err == nil) != tc.ok {
			t.Fatalf("classical %q: %v", tc.raw, err)
		}
	}
}

func TestRuleCompileBudgetsCancellationAndRedaction(t *testing.T) {
	for _, pattern := range []string{strings.Repeat("x", MaxRuleRegexBytes+1), strings.Repeat("(", MaxRuleRegexParens+1)} {
		if checkRulePayload("DOMAIN-REGEX", pattern) == nil {
			t.Fatal("regex input/structure budget ignored")
		}
	}
	for _, tc := range []struct {
		pattern string
		count   int
	}{
		{"x", MaxRuleRegexCount + 1}, {strings.Repeat("x", MaxRuleRegexBytes), MaxRuleRegexTotalBytes/MaxRuleRegexBytes + 1},
	} {
		w := newRuleWork()
		for i := 0; i < tc.count; i++ {
			err := checkClassicalRule(context.Background(), "DOMAIN-REGEX,"+tc.pattern, w)
			if (err != nil) != (i == tc.count-1) {
				t.Fatalf("aggregate regex work budget at %d: %v", i, err)
			}
		}
	}
	w := newRuleWork()
	w.bytes = MaxRuleBytes
	if checkClassicalRule(context.Background(), "DOMAIN,x", w) == nil {
		t.Fatal("aggregate rule bytes ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkClassicalRule(ctx, "DOMAIN,x", newRuleWork()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored", err)
	}
	for _, tc := range []struct{ typ, payload string }{{"DOMAIN-REGEX", "secret-sentinel["}, {"IP-CIDR", "secret-sentinel"}, {"DST-PORT", "secret-sentinel"}} {
		err := checkRulePayload(tc.typ, tc.payload)
		if err == nil || strings.Contains(err.Error(), "secret-sentinel") {
			t.Fatal("invalid payload accepted or disclosed")
		}
	}
}

func TestClassicalProviderIntegrationAndNoApproval(t *testing.T) {
	decl := "opaque-root: {sentinel: [untouched, {arbitrary: true}]}\nrule-providers: {rp: {type: file, behavior: classical, path: /never-open/rules.txt, format: text}}\n"
	r, m, blobs, expected := assetFixture(t)
	r.Baseline = append([]byte(decl), r.Baseline...)
	r.Candidate = append([]byte(decl), r.Candidate...)
	r.Binding.Baseline, r.Binding.Candidate = digest(r.Baseline), digest(r.Candidate)
	doc, err := parse([]byte(decl), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := declarationDigest(field(field(doc.Content[0], "rule-providers"), "rp"))
	if err != nil {
		t.Fatal(err)
	}
	blobs["classical"] = []byte("# inert synthetic rules\nAND,((DOMAIN,EXAMPLE.INVALID),(IP-CIDR,192.0.2.7/24,src))\nDOMAIN-REGEX,^(a,b){1,2}$\n")
	m.Entries = append(m.Entries, AssetEntry{ID: "classical", Kind: "rule-provider-text", Provider: "rp", Declaration: dh, SHA256: digest(blobs["classical"])})
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	expected = CatalogExpectation{Digest: digest(raw), Generation: m.Generation}
	r.Binding.AssetCatalog, r.Binding.AssetGeneration = expected.Digest, expected.Generation
	snap := loadAssets(t, m, blobs)
	before := append([]byte(nil), r.Candidate...)
	if _, err := VerifyAssetEvidence(context.Background(), r, snap, expected); err != nil {
		t.Fatal("bounded classical evidence", err)
	}
	if v, err := ValidateWithAssets(context.Background(), r, snap, expected); err == nil || v.Approved {
		t.Fatal("partial rule admission issued approval")
	}
	if !bytes.Equal(before, r.Candidate) {
		t.Fatal("candidate bytes modified")
	}
	for _, payload := range []string{"DOMAIN,EXAMPLE.INVALID", "AND,((DOMAIN,example.invalid),(NETWORK,TCP))"} {
		inline, err := parse([]byte("rule-providers: {r: {type: inline, behavior: classical, payload: ['"+payload+"']}}\n"), MaxNodeBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRuleProviderOptions(context.Background(), inline.Content[0], nil); err != nil {
			t.Fatal("inline classical", err)
		}
	}
	// Compile work is shared across providers rather than reset for every line.
	providers := "rule-providers:\n"
	for i := 0; i < 2; i++ {
		providers += fmt.Sprintf(" p%d: {type: inline, behavior: classical, payload: [", i)
		for j := 0; j < MaxRuleRegexCount/2+1; j++ {
			providers += "'DOMAIN-REGEX,x',"
		}
		providers += "]}\n"
	}
	inline, err := parse([]byte(providers), MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	if checkRuleProviderOptions(context.Background(), inline.Content[0], nil) == nil {
		t.Fatal("cross-provider regex budget ignored")
	}
	// Root and sub-rule sequences also share one compile budget.
	root := strings.Replace(semanticFixture, "MATCH,alpha,no-resolve", "DOMAIN-REGEX,x,alpha", 1)
	root += "sub-rules: {s: ["
	for i := 0; i < MaxRuleRegexCount; i++ {
		root += "'DOMAIN-REGEX,x,alpha',"
	}
	root += "]}\n"
	if checkReferences(context.Background(), []byte(root)) == nil {
		t.Fatal("root/sub-rule regex budget ignored")
	}
}

func TestYamlAssetKindBindingAndNoApproval(t *testing.T) {
	decl := "rule-providers: {rp: {type: file, behavior: domain, path: /never-open/rules.yaml}}\n"
	r, m, blobs, expected := assetFixture(t)
	r.Baseline = append([]byte(decl), r.Baseline...)
	r.Candidate = append([]byte(decl), r.Candidate...)
	r.Binding.Baseline, r.Binding.Candidate = digest(r.Baseline), digest(r.Candidate)
	doc, err := parse([]byte(decl), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := declarationDigest(field(field(doc.Content[0], "rule-providers"), "rp"))
	if err != nil {
		t.Fatal(err)
	}
	blobs["yaml-rules"] = []byte("payload:\n  - example.invalid\n  - '*.example.net'\n")
	m.Entries = append(m.Entries, AssetEntry{ID: "yaml-rules", Kind: "rule-provider-yaml", Provider: "rp", Declaration: dh, SHA256: digest(blobs["yaml-rules"])})
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	expected = CatalogExpectation{Digest: digest(raw), Generation: m.Generation}
	r.Binding.AssetCatalog, r.Binding.AssetGeneration = expected.Digest, expected.Generation
	snap := loadAssets(t, m, blobs)
	before := append([]byte(nil), r.Candidate...)
	if err := checkRuleProviderOptions(context.Background(), fieldMust(t, r.Candidate, "rule-providers"), snap); err != nil {
		t.Fatal("YAML stage", err)
	}
	if _, err := VerifyAssetEvidence(context.Background(), r, snap, expected); err != nil {
		t.Fatal("bounded yaml evidence", err)
	}
	if v, err := ValidateWithAssets(context.Background(), r, snap, expected); err == nil || v.Approved {
		t.Fatal("partial YAML evidence issued approval")
	}
	if !bytes.Equal(before, r.Candidate) {
		t.Fatal("candidate bytes modified")
	}

	// Different declaration formats cannot consume this YAML asset. The MRS
	// path is always rejected; no opaque bytes are treated as a valid MRS proof.
	for _, format := range []string{"text", "mrs"} {
		other := strings.ReplaceAll(decl, "path: /never-open/rules.yaml", "path: /never-open/rules.yaml, format: "+format)
		doc, err := parse([]byte(other), MaxNodeBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRuleProviderOptions(context.Background(), doc.Content[0], snap); err == nil {
			t.Fatalf("YAML asset accepted under %s format", format)
		}
	}
}
