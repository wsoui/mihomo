package dns

import (
	"context"
	"testing"
)

func TestClientEgressSurvivesRuntimeSnapshotUpdates(t *testing.T) {
	r := testResolver(t, answering("203.0.113.9"), answering("192.0.2.9"))
	defer r.Close()
	if r.ClientPolicyActive() {
		t.Fatal("empty policy unexpectedly active")
	}
	policyWith(t, r, FallbackAuto, Rule{ID: "node", Kind: KindDomain, Value: "route.example.com", Intent: IntentProxy, EgressGroup: "sg.gs", Enabled: true})
	if !r.ClientPolicyActive() {
		t.Fatal("DNS egress was lost in runtime snapshot")
	}
	if group, ok := r.RouteClientProxy("route.example.com"); !ok || group != "sg.gs" {
		t.Fatalf("client route = %q, %v", group, ok)
	}
	explain := r.Explain(context.Background(), "route.example.com")
	if explain.Rule == nil || explain.Rule.EgressGroup != "sg.gs" || explain.Verdict.Verdict != "proxy" || explain.EgressScope != "public-origin-only" {
		t.Fatalf("explanation lost egress: %+v", explain)
	}
	policyWith(t, r, FallbackAuto)
	if r.ClientPolicyActive() {
		t.Fatal("removed egress remained active")
	}
	if view := r.Explain(context.Background(), "route.example.com"); view.EgressScope != "" {
		t.Fatalf("removed egress retained scope: %+v", view)
	}
	if group, ok := r.RouteClientProxy("route.example.com"); ok {
		t.Fatalf("removed route remained %q", group)
	}
}
