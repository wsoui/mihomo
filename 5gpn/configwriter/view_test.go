package configwriter

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNarrowProjectionRetainsFullAuthorizedNode(t *testing.T) {
	raw := []byte("secret: protected-controller-secret\nproxies:\n - name: legacy\n   type: wireguard\n   private-key: synthetic-authorized-key\n   opaque: {nested: [a, b], enabled: false}\n   server: example.invalid\n   port: 443\nproxy-groups:\n - name: Proxies\n   type: select\n   proxies: [legacy]\nrules: [MATCH, 'MATCH,legacy,no-resolve']\n")
	view, err := ProjectNodes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Nodes) != 1 || !view.Nodes[0].InProxies || view.Nodes[0].Port != int64(443) || view.Nodes[0].Type != "wireguard" {
		t.Fatalf("bad projection %+v", view)
	}
	if !strings.Contains(view.Nodes[0].Config, "synthetic-authorized-key") || !strings.Contains(view.Nodes[0].Config, "opaque:") {
		t.Fatal("node data lost")
	}
	b, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "protected-controller-secret") {
		t.Fatal("whole config leaked")
	}
	nodes, _ := Revisions(raw)
	if view.Revision != nodes {
		t.Fatal("node revision changed")
	}
	fallback, err := ProjectFallback(raw)
	if err != nil || fallback.Group != "legacy" || len(fallback.Revision) != 32 {
		t.Fatalf("fallback %+v %v", fallback, err)
	}
}
func TestProjectionRejectsAmbiguousNamesAndSyntax(t *testing.T) {
	for _, raw := range []string{
		"proxies: [{name: a, type: http}, {name: a, type: socks5}]\nproxy-groups: [{name: Proxies, proxies: []}]",
		"proxies: [{name: Proxies, type: http}]\nproxy-groups: [{name: Proxies, proxies: []}]",
		"proxies: []\nproxy-groups: [{name: Proxies, proxies: []}, {name: Proxies}]",
		"proxies: []\nproxy-groups: [{name: Proxies, proxies: invalid}]",
		"proxies: &nodes []\nproxy-groups: []",
	} {
		if _, err := ProjectNodes([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if _, err := ProjectFallback([]byte("rules: ['MATCH']")); err == nil {
		t.Fatal("bad MATCH accepted")
	}
	if _, err := ProjectFallback([]byte("rules: []")); err == nil {
		t.Fatal("missing MATCH accepted")
	}
}
