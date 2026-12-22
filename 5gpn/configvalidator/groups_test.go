package configvalidator

import (
	"bytes"
	"context"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPinnedGroupSchemaSourceParity(t *testing.T) {
	load := func(dir string) map[string]string {
		t.Helper()
		result := map[string]string{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				switch ts.Name.Name {
				case "GroupCommonOption", "SelectorOption", "URLTestOption", "FallbackOption", "LoadBalanceOption":
				default:
					return false
				}
				var b bytes.Buffer
				if err := format.Node(&b, token.NewFileSet(), ts.Type); err != nil {
					t.Fatal(err)
				}
				result[ts.Name.Name] = b.String()
				return false
			})
		}
		return result
	}
	runtime, mirror := load("../../adapter/outboundgroup"), load(".")
	if len(runtime) != 5 || !reflect.DeepEqual(runtime, mirror) {
		t.Fatal("group schema drift", runtime, mirror)
	}
}

func TestGroupPureCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		ok           bool
	}{
		{"select", "type: select, default-selected: alpha", true},
		{"url-test", "type: url-test, tolerance: '42', interval: '300', lazy: true", true},
		{"fallback", "type: fallback, opaque: {password: sentinel, arbitrary: [1, 2]}", true},
		{"round-robin", "type: load-balance, strategy: round-robin", true},
		{"consistent", "type: load-balance, strategy: consistent-hashing", true},
		{"sticky", "type: load-balance, strategy: sticky-sessions", true},
		{"bad-strategy", "type: load-balance, strategy: random-sentinel", false},
		{"bad-tolerance", "type: url-test, tolerance: broken-sentinel", false},
		{"bad-interval", "type: select, interval: {secret: sentinel}", false},
		{"bad-string-boolean", "type: select, lazy: 'true'", false},
		{"integer-boolean", "type: select, lazy: 1", true},
		{"regex-lookahead", "type: select, filter: '(?=alpha)alpha`beta', exclude-filter: 'bad.*'", true},
		{"bad-filter", "type: select, filter: '(sentinel'", false},
		{"bad-exclude", "type: select, exclude-filter: '['", false},
		{"regex-budget", "type: select, filter: '" + strings.Repeat("x", MaxGroupRegexBytes+1) + "'", false},
		{"regex-parts", "type: select, filter: '" + strings.Repeat("x`", MaxGroupRegexParts) + "'", false},
		{"status", "type: select, expected-status: '200,302/500-400/[ 123 ]/65536//'", true},
		{"bad-status", "type: select, expected-status: '200/sentinel'", false},
		{"relay-removed", "type: relay", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parse([]byte("groups: [{name: group, proxies: [alpha], "+tc.fields+"}]"), MaxConfigBytes)
			if err != nil {
				t.Fatal(err)
			}
			seq := field(doc.Content[0], "groups")
			before, _ := encode(doc)
			err = checkGroupOptions(context.Background(), seq)
			if (err == nil) != tc.ok {
				t.Fatalf("compatibility=%v, expected %v", err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "sentinel") {
				t.Fatal("option value leaked")
			}
			after, _ := encode(doc)
			if !bytes.Equal(before, after) {
				t.Fatal("source YAML modified")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	doc := optionNode(t, "groups: [{name: group, type: select}]")
	if checkGroupOptions(ctx, field(doc, "groups")) == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestGroupRangeAdmission(t *testing.T) {
	for _, s := range []string{"", "*", "  * ", "/", " ", "200/ /302", "[200]-[300]", "300-200", "65536", "18446744073709551615", strings.Repeat("/", 27)} {
		if err := checkGroupStatus(s); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"*/*", "-1", "200-", "1-2-3", "18446744073709551616", strings.Repeat("/", 28)} {
		if checkGroupStatus(s) == nil {
			t.Fatalf("invalid status %q admitted", s)
		}
	}
}

func TestGroupOptionsEnforcedByReferencesAndNeverApprove(t *testing.T) {
	raw := []byte("proxies: [{name: alpha, type: http, server: example.invalid, port: 80}]\nproxy-groups: [{name: Proxies, type: select, proxies: [alpha], expected-status: bad-sentinel}]\nrules: ['MATCH,alpha']\n")
	if checkReferences(context.Background(), raw) == nil {
		t.Fatal("group schema gate bypassed by reference path")
	}
	r, m, b, e := assetFixture(t)
	r.Baseline = []byte(strings.Replace(string(r.Baseline), "type: select,", "type: select, filter: '[',", 1))
	r.Candidate = []byte(strings.Replace(string(r.Candidate), "type: select,", "type: select, filter: '[',", 1))
	r.Binding.Baseline = digest(r.Baseline)
	r.Binding.Candidate = digest(r.Candidate)
	proof, err := VerifyAssetEvidence(context.Background(), r, loadAssets(t, m, b), e)
	if err != nil {
		t.Fatal(err)
	}
	if proof.CheckTransaction(context.Background(), r, e) == nil {
		t.Fatal("asset-aware reference path bypassed group gate")
	}
	if v, err := ValidateWithAssets(context.Background(), r, loadAssets(t, m, b), e); err == nil || v.Approved {
		t.Fatal("invalid group approved")
	}
}
