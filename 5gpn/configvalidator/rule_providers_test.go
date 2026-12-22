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
	"gopkg.in/yaml.v3"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/trie"
)

func TestPinnedRuleProviderSchemaSourceParity(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "../../rules/provider/parse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var runtime string
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, sp := range g.Specs {
			ts, ok := sp.(*ast.TypeSpec)
			if ok && ts.Name.Name == "ruleProviderSchema" {
				var b strings.Builder
				if err := format.Node(&b, token.NewFileSet(), ts.Type); err != nil {
					t.Fatal(err)
				}
				runtime = b.String()
			}
		}
	}
	f, err = parser.ParseFile(token.NewFileSet(), "rule_provider_schema.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mirror string
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, sp := range g.Specs {
			ts, ok := sp.(*ast.TypeSpec)
			if ok && ts.Name.Name == "ruleProviderSchema" {
				var b strings.Builder
				if err := format.Node(&b, token.NewFileSet(), ts.Type); err != nil {
					t.Fatal(err)
				}
				mirror = b.String()
			}
		}
	}
	if runtime == "" || runtime != mirror {
		t.Fatalf("schema drift: runtime %q mirror %q", runtime, mirror)
	}
	// Pin the provider's YAML field shape and first-item precedence independently
	// of its runtime imports. A change requires another strict-subset review.
	provider, err := os.ReadFile("../../rules/provider/provider.go")
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"type RulePayload struct", "Payload []string `yaml:\"payload\"`", "Rules   []string `yaml:\"rules\"`", "if len(schema.Rules) > 0", "if len(schema.Payload) > 0", "str = schema.Rules[0]", "str = schema.Payload[0]"}
	text := string(provider)
	for _, fragment := range expected {
		if !strings.Contains(text, fragment) {
			t.Fatalf("pinned YAML parser source drift: missing %q", fragment)
		}
	}
	// Complete normalized parser declaration catches branch/precedence drift.
	f, err = parser.ParseFile(token.NewFileSet(), "../../rules/provider/provider.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var runtimeParser, localParser string
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "rulesParse" {
			var b strings.Builder
			if err := format.Node(&b, token.NewFileSet(), fn); err != nil {
				t.Fatal(err)
			}
			runtimeParser = b.String()
		}
	}
	f, err = parser.ParseFile(token.NewFileSet(), "rule_providers.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "checkRuleProviderYAMLWork" {
			var b strings.Builder
			if err := format.Node(&b, token.NewFileSet(), fn); err != nil {
				t.Fatal(err)
			}
			localParser = b.String()
		}
	}
	if runtimeParser == "" || localParser == "" {
		t.Fatal("missing source-fenced YAML parser")
	}
	// Source-mirror negative control: changing the pinned precedence must differ.
	if !strings.Contains(runtimeParser, "str = schema.Payload[0]") || !strings.Contains(runtimeParser, "str = schema.Rules[0]") {
		t.Fatal("pinned YAML precedence source drift")
	}
}

func decodeRP(t *testing.T, raw string) ruleProviderSchema {
	t.Helper()
	doc, err := parse([]byte(raw), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	n := field(field(doc.Content[0], "rule-providers"), "r")
	var m map[string]any
	if n.Decode(&m) != nil {
		t.Fatal("map decode")
	}
	var got ruleProviderSchema
	if err := structure.NewDecoder(structure.Option{TagName: "provider", WeaklyTypedInput: true}).Decode(m, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRuleProviderDeclarationsAndPinnedDefaults(t *testing.T) {
	good := []string{
		`type: file, behavior: domain, path: ./domains.txt`,
		`type: http, behavior: ipcidr, format: text, url: https://example.invalid/list, interval: '60', size-limit: '4096'`,
		`type: inline, behavior: domain, payload: [example.invalid, '*.example.net', '']`,
		`type: inline, behavior: domain, payload: []`,
		`type: inline, behavior: ipcidr, payload: [192.0.2.0/24, 2001:db8::/32]`,
	}
	for _, decl := range good {
		t.Run(decl, func(t *testing.T) {
			raw := "rule-providers: {r: {" + decl + "}}"
			doc, err := parse([]byte(raw), MaxNodeBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkRuleProviderOptions(context.Background(), doc.Content[0], nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, decl := range []string{
		`type: file, path: ./domains.txt`, `type: http, behavior: domain`, `type: file, behavior: DOMAIN, path: x`,
		`type: remote, behavior: domain, path: x`, `type: file, behavior: domain, path: x, format: json`,
		`type: inline, behavior: classical, payload: ['MATCH,alpha']`,
		`type: inline, behavior: domain, payload: ['bad/domain']`, `type: inline, behavior: domain, payload: ['bad..domain']`,
		`type: inline, behavior: ipcidr, payload: ['not-a-cidr']`, `type: inline, behavior: ipcidr, payload: ['2001:db8::/129']`,
		`type: inline, behavior: domain, payload: ['` + strings.Repeat("x", maxRuleProviderLineBytes+1) + `']`,
	} {
		t.Run("reject/"+decl, func(t *testing.T) {
			doc, err := parse([]byte("rule-providers: {r: {"+decl+"}}"), MaxNodeBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkRuleProviderOptions(context.Background(), doc.Content[0], nil); err == nil {
				t.Fatal("invalid declaration admitted")
			}
		})
	}
	// The exact same weak decoder must preserve runtime int64 and numeric strings.
	got := decodeRP(t, "rule-providers: {r: {type: http, behavior: domain, url: https://example.invalid, interval: '12', size-limit: '4096'}}")
	if got.Interval != 12 || got.SizeLimit != 4096 {
		t.Fatalf("weak conversion changed: %+v", got)
	}
}

func TestRuleProviderInlineDifferentialSourceSubset(t *testing.T) {
	for _, tc := range []struct {
		behavior, format, body string
		ok                     bool
	}{
		{"domain", "text", "example.invalid\n*.example.net\n# comment\n// comment\n", true},
		{"ipcidr", "text", "192.0.2.0/24\n2001:db8::/32\n", true},
		{"domain", "text", "bad/domain\n", false},
		{"domain", "text", "example..invalid\n", false},
		{"ipcidr", "text", "192.0.2.0/33\n", false},
		{"classical", "text", "DOMAIN,example.invalid\n", true},
		{"domain", "yaml", "payload:\n  - example.invalid\n  - '*.example.net'\n", true},
		{"ipcidr", "yaml", "rules:\n  - 192.0.2.0/24\n  - 2001:db8::/32\n", true},
		{"classical", "yaml", "rules:\n  - 'DOMAIN,example.invalid'\n  - 'IP-CIDR,192.0.2.0/24,alpha'\n", true},
		{"domain", "mrs", "anything", false},
		{"domain", "yaml", "payload: [example.invalid]\\n", false},
		{"domain", "yaml", "payload:\\n  - example.invalid\\n  - duplicate-line\\n", false},
		{"domain", "yaml", "other:\\n  - example.invalid\\n", false},
		{"domain", "yaml", "payload:\\n  - |\\n    example.invalid\\n", false},
		{"domain", "yaml", "payload:\\n  - example.invalid\\nextra: ignored\\n", false},
		{"domain", "yaml", "payload:\\n  - example.invalid\\n---\\npayload:\\n  - duplicate.invalid\\n", false},
		{"ipcidr", "yaml", "payload:\\n  - 192.0.2.0/33\\n", false},
		{"classical", "yaml", "rules:\\n  - 'MATCH,alpha'\\n", false},
		{"classical", "yaml", "rules:\\n  - 'DOMAIN-REGEX,secret-sentinel['\\n", false},
	} {
		t.Run(tc.behavior+"/"+tc.format+"/"+tc.body, func(t *testing.T) {
			if tc.format == "text" && tc.behavior != "classical" {
				for _, line := range strings.Split(tc.body, "\n") {
					trim := strings.TrimSpace(line)
					if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
						continue
					}
					var err error
					if tc.behavior == "domain" {
						if strings.ContainsRune(trim, '/') {
							err = os.ErrInvalid
						} else {
							_, err = trie.ValidAndSplitDomain(trim)
						}
					} else {
						_, err = netip.ParsePrefix(trim)
					}
					if (err == nil) != tc.ok {
						t.Fatalf("pinned strategy insert admission disagreement: %q %v", trim, err)
					}
				}
			}
			if err := checkRuleProviderText(context.Background(), tc.behavior, tc.format, []byte(tc.body)); (err == nil) != tc.ok {
				t.Fatalf("checker=%v expected=%v", err, tc.ok)
			}
		})
	}
}

func TestRuleProviderAssetEvidenceBindsDeclarationAndContent(t *testing.T) {
	r, m, blobs, e := assetFixture(t)
	baseline := strings.Replace(string(r.Baseline), "proxies: [", "rule-providers:\n rp: {type: file, behavior: domain, path: /fixed/rules.txt, format: text}\nproxies: [", 1)
	candidate := strings.Replace(string(r.Candidate), "proxies: [", "rule-providers:\n rp: {type: file, behavior: domain, path: /fixed/rules.txt, format: text}\nproxies: [", 1)
	r.Baseline = []byte(baseline)
	r.Candidate = []byte(candidate)
	r.Binding.Baseline = digest(r.Baseline)
	r.Binding.Candidate = digest(r.Candidate)
	declDoc, err := parse([]byte("rule-providers: {rp: {type: file, behavior: domain, path: /fixed/rules.txt, format: text}}"), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	decl := field(field(declDoc.Content[0], "rule-providers"), "rp")
	dh, err := declarationDigest(decl)
	if err != nil {
		t.Fatal(err)
	}
	blobs["rp-text"] = []byte("remote.example\n*.example.net\n")
	m.Entries = append(m.Entries, AssetEntry{ID: "rp-text", Kind: "rule-provider-text", Provider: "rp", Declaration: dh, SHA256: digest(blobs["rp-text"])})
	raw, _ := json.Marshal(m)
	e = CatalogExpectation{Digest: digest(raw), Generation: m.Generation}
	r.Binding.AssetCatalog = e.Digest
	r.Binding.AssetGeneration = e.Generation
	snap := loadAssets(t, m, blobs)
	if err := checkRuleProviderOptions(context.Background(), fieldMust(t, r.Candidate, "rule-providers"), snap); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"proxies: []\n",
		"rule-providers: {}\n",
		"rule-providers: {rp: {type: inline, behavior: domain, payload: [example.invalid]}}\n",
	} {
		doc, err := parse([]byte(raw), MaxNodeBytes)
		if err != nil {
			t.Fatal(err)
		}
		if checkRuleProviderOptions(context.Background(), doc.Content[0], snap) == nil {
			t.Fatal("orphaned external provider evidence admitted")
		}
	}
	if v, err := ValidateWithAssets(context.Background(), r, snap, e); err == nil || v.Approved {
		t.Fatal("rule provider partial proof issued approval")
	}
	// Keep unrelated root fields opaque and byte-preserved through the pure path.
	before := append([]byte(nil), r.Candidate...)
	if _, err := ValidateWithAssets(context.Background(), r, snap, e); err == nil {
		t.Fatal("partial validator unexpectedly approved")
	}
	if !bytes.Equal(before, r.Candidate) {
		t.Fatal("opaque candidate bytes changed")
	}
	stale := append([]byte(nil), blobs["rp-text"]...)
	stale[0] = '!'
	bad := m
	bad.Entries = append([]AssetEntry(nil), m.Entries...)
	bad.Entries[len(bad.Entries)-1].SHA256 = digest(stale)
	badRaw, _ := json.Marshal(bad)
	badBlobs := map[string][]byte{}
	for k, v := range blobs {
		badBlobs[k] = append([]byte(nil), v...)
	}
	badBlobs["rp-text"] = stale
	if _, err := LoadPinnedAssetSnapshot(context.Background(), badRaw, badBlobs, digest(badRaw)); err != nil {
		t.Fatal("internally pinned changed corpus should parse, validation must check semantics")
	}
	badBlobs["rp-text"] = []byte("bad/domain\n")
	bad.Entries[len(bad.Entries)-1].SHA256 = digest(badBlobs["rp-text"])
	badRaw, _ = json.Marshal(bad)
	badSnap, err := LoadPinnedAssetSnapshot(context.Background(), badRaw, badBlobs, digest(badRaw))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRuleProviderOptions(context.Background(), fieldMust(t, r.Candidate, "rule-providers"), badSnap); err == nil {
		t.Fatal("malformed pinned domain content admitted")
	}
}
func fieldMust(t *testing.T, raw []byte, key string) *yaml.Node {
	t.Helper()
	doc, err := parse(raw, MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	n := field(doc.Content[0], key)
	if n == nil {
		t.Fatal("missing field", key)
	}
	return doc.Content[0]
}

func TestRuleProviderYAMLScalarAndCancellationGuards(t *testing.T) {
	for _, body := range []string{
		"payload:\n  - 123\n", "payload:\n  - true\n", "payload:\n  - null\n",
		"payload:\n  - 2026-12-22\n", "payload:\n  - {nested: value}\n", "payload:\n  - [nested]\n",
	} {
		doc, err := parse([]byte(body), MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
		item := doc.Content[0].Content[1].Content[0]
		if item.Kind == yaml.ScalarNode && item.Tag == "!!str" {
			t.Fatalf("fixture is string: %q", body)
		}
		if checkRuleProviderYAMLWork(context.Background(), "domain", []byte(body), newRuleWork()) == nil {
			t.Fatalf("non-string YAML item admitted: %q", body)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkRuleProviderYAMLWork(ctx, "domain", []byte("payload:\n  - example.invalid\n"), newRuleWork()); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-parse cancellation ignored: %v", err)
	}
	large := []byte("payload:\n" + strings.Repeat("  - example.invalid\n", 1000))
	ctx, cancel = context.WithCancel(context.Background())
	ctx = &cancelOnFirstErrContext{Context: ctx, cancel: cancel}
	if err := checkRuleProviderYAMLWork(ctx, "domain", large, newRuleWork()); !errors.Is(err, context.Canceled) {
		t.Fatalf("physical-line cancellation ignored: %v", err)
	}
}

type cancelOnFirstErrContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelOnFirstErrContext) Err() error {
	c.checks++
	if c.checks > 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestRuleProviderBudgetsAndCancellation(t *testing.T) {
	raw := "rule-providers: {r: {type: inline, behavior: domain, payload: [example.invalid]}}"
	doc, err := parse([]byte(raw), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if checkRuleProviderOptions(ctx, doc.Content[0], nil) == nil {
		t.Fatal("cancel ignored")
	}
	entries := make([]string, maxRuleProviderEntries+1)
	for i := range entries {
		entries[i] = "r" + strconv.Itoa(i) + ": {type: file, behavior: domain, path: x}"
	}
	doc, err = parse([]byte("rule-providers: {"+strings.Join(entries, ",")+"}"), MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	if checkRuleProviderOptions(context.Background(), doc.Content[0], nil) == nil {
		t.Fatal("entry budget ignored")
	}
}
