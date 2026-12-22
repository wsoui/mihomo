package configvalidator

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestGroupRegexWorkBudgetSpansAllGroupsAndBothFilters(t *testing.T) {
	tests := []struct {
		name, raw string
		ok        bool
	}{
		{"compile-limit", strings.Repeat(" - {name: g, type: select, filter: x}\n", MaxGroupRegexCount), true},
		{"compile-excess", strings.Repeat(" - {name: g, type: select, filter: x}\n", MaxGroupRegexCount+1), false},
		{"both-filters", strings.Repeat(" - {name: g, type: select, filter: x, exclude-filter: y}\n", MaxGroupRegexCount/2+1), false},
		{"byte-limit", strings.Repeat(" - {name: g, type: select, filter: '"+strings.Repeat("x", MaxGroupRegexBytes)+"'}\n", MaxGroupRegexTotalBytes/MaxGroupRegexBytes), true},
		{"byte-excess", strings.Repeat(" - {name: g, type: select, filter: '"+strings.Repeat("x", MaxGroupRegexBytes)+"'}\n", MaxGroupRegexTotalBytes/MaxGroupRegexBytes+1), false},
		{"structure-limit", " - {name: g, type: select, filter: '" + strings.Repeat("(x)", MaxGroupRegexParens) + "'}\n", true},
		{"structure-excess", " - {name: g, type: select, filter: '" + strings.Repeat("(x)", MaxGroupRegexParens+1) + "'}\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parse([]byte("groups:\n"+tc.raw), MaxConfigBytes)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := encode(doc)
			err = checkGroupOptions(context.Background(), field(doc.Content[0], "groups"))
			if (err == nil) != tc.ok {
				t.Fatalf("admission=%v wanted ok=%v", err, tc.ok)
			}
			after, _ := encode(doc)
			if string(before) != string(after) {
				t.Fatal("group tree modified")
			}
		})
	}
}

func TestGroupRegexBudgetEnforcedViaReferenceGate(t *testing.T) {
	var groups strings.Builder
	groups.WriteString("proxies: [{name: alpha, type: http, server: example.invalid, port: 80}]\nproxy-groups:\n - {name: Proxies, type: select, proxies: [alpha]}\n")
	for i := 0; i < MaxGroupRegexCount+1; i++ {
		fmt.Fprintf(&groups, " - {name: g%d, type: select, proxies: [alpha], filter: sentinel}\n", i)
	}
	groups.WriteString("rules: ['MATCH,alpha']\n")
	err := checkReferences(context.Background(), []byte(groups.String()))
	if err == nil {
		t.Fatal("reference path bypassed cumulative group work limit")
	}
	if strings.Contains(err.Error(), "sentinel") {
		t.Fatal("filter content leaked")
	}
}
