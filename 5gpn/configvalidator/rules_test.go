package configvalidator

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNestedRuleReferenceCorpus(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"AND,((NETWORK,TCP),(RULE-SET,rp)),alpha", true},
		{"OR,((NOT,((RULE-SET,rp))),(DOMAIN,example.invalid)),alpha", true},
		{"SUB-RULE,(AND,((NETWORK,UDP),(RULE-SET,rp))),s", true},
		{"DOMAIN-REGEX,^(a,b){1,2}$,alpha", true},
		{"AND,((DOMAIN-REGEX,^(a,b){1,2}$),(RULE-SET,rp)),alpha", true},
		{"AND,((RULE-SET,missing)),alpha", false},
		{"NOT,((AND,((RULE-SET,missing)))),alpha", false},
		{"SUB-RULE,(OR,((RULE-SET,missing))),s", false},
		{"AND,((SUB-RULE,(NETWORK,TCP),s)),alpha", false},
		{"AND,((MATCH,alpha)),alpha", false},
		{"NOT,((NETWORK,TCP),(NETWORK,UDP)),alpha", false},
		{"SUB-RULE,(NETWORK,TCP),(NETWORK,UDP),s", false},
		{"AND,((RULE-SET,rp),alpha", false},
		{"NOT,(RULE-SET,rp),alpha", false},
		{"AND,((RULE-SET,rp))),alpha", false},
		{"UNKNOWN,payload,alpha", false},
		{"AND,((UNKNOWN,payload)),alpha", false},
		{"DOMAIN,,alpha", false},
		// Preserve the pinned parser's permissive behavior. These reference
		// positives are not payload validation or semantic approval.
		{"AND,(),alpha", true},
		{"OR,(ignored),alpha", true},
		{"AND,(RULE-SET,rp)(NETWORK,TCP),alpha", true},
		{"AND,((RULE-SET,rp)ignored(NETWORK,TCP)),alpha", true},
		{"MATCH,alpha,ignored", true},
		{"DST-PORT,443,alpha,unknown-parameter", true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			raw := strings.Replace(semanticFixture, "MATCH,alpha,no-resolve", tc.raw, 1)
			raw += "rule-providers: {rp: {type: file, behavior: domain, path: /never-read}}\nsub-rules: {s: ['MATCH,legacy']}\n"
			err := checkReferences(context.Background(), []byte(raw))
			if (err == nil) != tc.ok {
				t.Fatalf("reference result %v; want accepted=%v", err, tc.ok)
			}
		})
	}
}

func TestNestedRuleReferenceBudgetsAndCancellation(t *testing.T) {
	named, providers := map[string]bool{"alpha": true}, map[string]bool{"rp": true}
	noSubs := func(string) error { return errors.New("unexpected sub-rule") }
	for _, depth := range []int{3, MaxDepth + 1} {
		condition := "RULE-SET,rp"
		for i := 0; i < depth; i++ {
			condition = "NOT,((" + condition + "))"
		}
		budget := MaxTreeNodes
		err := ruleReferences(context.Background(), condition+",alpha", named, providers, noSubs, &budget)
		if (err == nil) != (depth == 3) {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
	budget := 2
	if err := ruleReferences(context.Background(), "AND,((RULE-SET,rp),(RULE-SET,rp)),alpha", named, providers, noSubs, &budget); err == nil {
		t.Fatal("node budget ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	budget = MaxTreeNodes
	if err := ruleReferences(ctx, "MATCH,alpha", named, providers, noSubs, &budget); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation ignored: %v", err)
	}
	if _, err := logicChildren(ctx, "((NETWORK,TCP))"); !errors.Is(err, context.Canceled) {
		t.Fatalf("logic scan cancellation ignored: %v", err)
	}
}

func TestPureRulePayloadCompatibility(t *testing.T) {
	for _, tc := range []struct {
		typ, payload string
		ok           bool
	}{
		{"NETWORK", "tcp", true}, {"NETWORK", "all", false},
		{"IP-CIDR", "192.0.2.7/24", true}, {"IP-CIDR6", "192.0.2.1/32", true},
		{"IP-CIDR", "example.invalid/24", false}, {"IP-SUFFIX", "2001:db8::1/129", false},
		{"DOMAIN-REGEX", "(?<=example)\\.invalid$", true}, {"DOMAIN-REGEX", "[", false},
		{"PROCESS-NAME-REGEX", "^(a+)\\1$", true}, {"PROCESS-PATH-REGEX", "(", false},
		{"DST-PORT", "443/8000-8080", true}, {"SRC-PORT", "9000-8000", true},
		{"DST-PORT", "65536", true}, // Pinned runtime truncates to uint16.
		{"DST-PORT", "[443]-[444]", true}, {"DST-PORT", "*", false},
		{"DST-PORT", "//", false}, {"DST-PORT", "1-2-3", false},
		{"DST-PORT", "18446744073709551616", false},
		{"DSCP", "*", true}, {"DSCP", "63", true}, {"DSCP", "64", false},
		{"DSCP", "256", true}, // Same uint8 cast; no normalization.
		{"DSCP", "0-64", false}, {"UID", "4294967296", true},
		{"IN-TYPE", "socks/HTTP/INNER", true}, {"IN-TYPE", "unknown", false},
		{"IN-USER", "a//b", false}, {"IN-NAME", "a/b", true}, {"REMATCH-NAME", "a/ ", false},
		{"DOMAIN-WILDCARD", "[", true}, // Runtime has no compile-time wildcard validation.
	} {
		t.Run(tc.typ+"/"+tc.payload, func(t *testing.T) {
			err := checkRulePayload(tc.typ, tc.payload)
			if (err == nil) != tc.ok {
				t.Fatalf("payload result %v; want accepted=%v", err, tc.ok)
			}
		})
	}
	if err := checkRulePayload("DST-PORT", strings.Repeat("1/", 28)+"1"); err == nil {
		t.Fatal("range count budget ignored")
	}
}
