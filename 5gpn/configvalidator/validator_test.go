package configvalidator

import (
	"context"
	"testing"
)

func TestIncompleteValidatorNeverApproves(t *testing.T) {
	for _, typ := range []string{"http", "wireguard", "openvpn", "tailscale", "zerotier"} {
		raw := []byte("proxies: [{name: legacy, type: " + typ + "}]\nproxy-groups: [{name: Proxies, type: select, proxies: [legacy]}]\nrules: [\"MATCH,legacy\"]\n")
		op := []byte(`{"Kind":"fallback.set","Payload":{"Group":"legacy"}}`)
		r := Request{Baseline: raw, Candidate: raw, Operation: op}
		r.Binding = Binding{Baseline: digest(raw), Candidate: digest(raw), Operation: digest(op), Policy: Policy, Dialect: "test-build"}
		v, err := Validate(context.Background(), r)
		if err == nil || v.Approved {
			t.Fatalf("incomplete validator approved %s", typ)
		}
		if err.Error() != "semantic schema/reference validation not implemented; no approval issued" {
			t.Fatalf("legacy %s rejected prematurely: %v", typ, err)
		}
	}
}
