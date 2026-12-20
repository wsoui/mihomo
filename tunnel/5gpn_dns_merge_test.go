package tunnel

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"
)

func TestDNSClientEgressUsesProtectedPrefixAndDirect(t *testing.T) {
	previousPolicy := trafficPolicy.Load()
	previousEgress := egressProxyNames.Load()
	previousClients := clientRouteProxyNames.Load()
	configMux.Lock()
	oldRules, oldSubrules, oldProxies, oldMode := rules, subRules, proxies, mode
	configMux.Unlock()
	defer func() {
		trafficPolicy.Store(previousPolicy)
		egressProxyNames.Store(previousEgress)
		clientRouteProxyNames.Store(previousClients)
		configMux.Lock()
		rules, subRules, proxies, mode = oldRules, oldSubrules, oldProxies, oldMode
		refreshFixedClientBoundaryLocked()
		routingConfigEpoch.Add(1)
		configMux.Unlock()
	}()
	parse := func(kind, payload, adapter string, params ...string) C.Rule {
		t.Helper()
		r, err := R.ParseRule(kind, payload, adapter, params, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	panel := parse("DOMAIN", "console.example.com", "DIRECT")
	private := parse("IP-CIDR", "10.0.0.0/8", "REJECT", "no-resolve")
	guard := parse("AND", "((NETWORK,UDP),(DST-PORT,443))", "REJECT")
	fallback := parse("MATCH", "", "Proxies")
	direct := &tunnelTestProxy{name: "DIRECT", type_: C.Direct, udp: true}
	reject := &tunnelTestProxy{name: "REJECT", type_: C.Reject, udp: true}
	node := &tunnelTestProxy{name: "sg.gs", type_: C.Shadowsocks, udp: true}
	configMux.Lock()
	rules = []C.Rule{panel, private, guard, fallback}
	subRules = nil
	proxies = map[string]C.Proxy{"DIRECT": direct, "REJECT": reject, "sg.gs": node, "Proxies": &tunnelTestProxy{name: "Proxies", type_: C.Selector, udp: true}}
	mode = Rule
	refreshFixedClientBoundaryLocked()
	routingConfigEpoch.Add(1)
	configMux.Unlock()
	publishEgressProxyNames(proxies)

	for _, test := range []struct {
		name, host, target string
		want               C.Proxy
	}{
		{"concrete node", "route.example.com", "sg.gs", node},
		{"direct UI selection", "route.example.com", "DIRECT", direct},
		{"missing node fails closed", "route.example.com", "removed", reject},
		{"panel boundary wins", "console.example.com", "sg.gs", direct},
	} {
		t.Run(test.name, func(t *testing.T) {
			SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: test.target})
			m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: test.host, DstPort: 443}
			prefix, p, r, _, err := prepareClientRouting(m)
			if err != nil {
				t.Fatal(err)
			}
			p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
			if err != nil || p != test.want {
				t.Fatalf("proxy=%v err=%v, want %v", p, err, test.want)
			}
		})
	}

	// A DNS egress claim must not silently enter ordinary fallback when the
	// canonical safety boundary is missing.
	SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: "sg.gs"})
	configMux.Lock()
	rules = []C.Rule{panel, private, fallback}
	refreshFixedClientBoundaryLocked()
	routingConfigEpoch.Add(1)
	configMux.Unlock()
	m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: "route.example.com", DstPort: 443}
	if _, _, _, decided, err := prepareClientRouting(m); !decided || err == nil {
		t.Fatalf("missing boundary did not fail closed: decided=%v err=%v", decided, err)
	}
}
