package tunnel

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"
)

// Preserve the seed-shaped management and IP prefix under the explicitly
// approved public-only DNS contract. Concrete private/gateway addresses remain
// non-overridable; host-only cases additionally run the public pinning guard.
func TestBackendEvidenceDNSOrderingAndManagementBoundary(t *testing.T) {
	dnsPublicFixtures(t)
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
	console := "console.example.com"
	fixed := []C.Rule{}
	fixed = append(fixed, parse("AND", "((DOMAIN,"+console+"),(NETWORK,UDP))", "REJECT"))
	for _, port := range []string{"80", "8080", "8443", "5060"} {
		fixed = append(fixed, parse("AND", "((DOMAIN,"+console+"),(DST-PORT,"+port+"))", "REJECT"))
	}
	fixed = append(fixed, parse("AND", "((NOT,((IN-TYPE,INNER))),(DOMAIN,"+console+"))", "DIRECT"), parse("DOMAIN", console, "REJECT"))
	for _, prefix := range []string{"198.51.100.1/32", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"} {
		fixed = append(fixed, parse("IP-CIDR", prefix, "REJECT", "no-resolve"))
	}
	guard := parse("AND", "((NETWORK,UDP),(DST-PORT,443))", "REJECT")
	fixed = append(fixed, guard, parse("MATCH", "", "Proxies"))
	direct := &tunnelTestProxy{name: "DIRECT", type_: C.Direct, udp: true}
	reject := &tunnelTestProxy{name: "REJECT", type_: C.Reject, udp: true}
	node := &tunnelTestProxy{name: "sg.gs", type_: C.Shadowsocks, udp: true}
	fallback := &tunnelTestProxy{name: "Proxies", type_: C.Selector, udp: true}
	configMux.Lock()
	rules = fixed
	subRules = map[string][]C.Rule{"bypass": {parse("MATCH", "", "DIRECT")}}
	proxies = map[string]C.Proxy{"DIRECT": direct, "REJECT": reject, "sg.gs": node, "Proxies": fallback}
	mode = Rule
	refreshFixedClientBoundaryLocked()
	routingConfigEpoch.Add(1)
	configMux.Unlock()
	publishEgressProxyNames(proxies)

	// A hostname-only management prefix is NOT an independent management
	// address boundary. This counterexample proves why mechanically deferring
	// the IP suffix for every DNS claim is not an acceptable implementation.
	t.Run("management alias counterexample for proposed prefix split", func(t *testing.T) {
		SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: "DIRECT"})
		m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: "127.0.0.1", SniffHost: "dns-alias.example.com", DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 9090}
		configMux.RLock()
		managementOnly := matchRuleList(m, newRuleMatchHelper(m), fixed[:7])
		currentPrefix := matchRuleList(m, newRuleMatchHelper(m), fixed[:len(fixed)-1])
		configMux.RUnlock()
		if managementOnly.matched || currentPrefix.proxy != reject {
			t.Fatalf("counterexample invalid: management matched=%v current=%v", managementOnly.matched, currentPrefix.proxy)
		}
		if target, ok := clientRouteProxyFor(m); !ok || target != "DIRECT" || m.RemoteAddress() != "127.0.0.1:9090" {
			t.Fatalf("counterexample invalid: target=%q routed=%v address=%s", target, ok, m.RemoteAddress())
		}
		t.Log("A blanket DNS-before-private reorder without public validation would authorize DIRECT to 127.0.0.1:9090; retain private REJECT and public-only authorization")
	})
	for _, test := range []struct {
		name, host, ip, target, special string
		network                         C.NetWork
		kind                            C.Type
		port                            uint16
		action                          C.ClientRouteAction
		want                            C.Proxy
	}{
		{name: "public concrete DNS target", host: "route.example.com", ip: "8.8.8.8", target: "sg.gs", want: node},
		{name: "public DIRECT DNS target", host: "route.example.com", ip: "8.8.8.8", target: "DIRECT", want: direct},
		{name: "missing DNS target fails closed", host: "route.example.com", ip: "8.8.8.8", target: "removed", want: reject},
		{name: "gateway DstIP defeats concrete DNS claim", host: "route.example.com", ip: "198.51.100.1", target: "sg.gs", want: reject},
		{name: "private DstIP defeats concrete DNS claim", host: "route.example.com", ip: "10.1.2.3", target: "sg.gs", want: reject},
		{name: "private DstIP defeats DIRECT DNS claim", host: "route.example.com", ip: "10.1.2.3", target: "DIRECT", want: reject},
		{name: "unresolved public host is checked and pinned after prefix", host: "route.example.com", target: "sg.gs", want: node},
		{name: "no DNS claim private still rejected", host: "route.example.com", ip: "10.1.2.3", want: reject},
		{name: "no DNS claim ordinary MATCH", host: "route.example.com", ip: "8.8.8.8", want: fallback},
		{name: "management hostname wins over DNS node", host: console, ip: "127.0.0.1", target: "sg.gs", want: direct},
		{name: "management blocked port wins over DNS DIRECT", host: console, ip: "127.0.0.1", target: "DIRECT", port: 8080, want: reject},
		{name: "management UDP wins over DNS DIRECT", host: console, target: "DIRECT", network: C.UDP, port: 53, want: reject},
		{name: "fixed UDP443 wins over node", host: "route.example.com", target: "sg.gs", network: C.UDP, want: reject},
		{name: "SpecialRules cannot bypass private prefix", host: "route.example.com", ip: "10.1.2.3", target: "sg.gs", special: "bypass", want: reject},
		{name: "extension DIRECT still subordinate to private prefix", host: "route.example.com", ip: "10.1.2.3", target: "sg.gs", action: C.ClientRouteDirect, want: reject},
		{name: "extension REJECT beats public DNS target", host: "route.example.com", ip: "8.8.8.8", target: "sg.gs", action: C.ClientRouteReject, want: reject},
		{name: "INNER console cannot use panel allow", host: console, ip: "127.0.0.1", target: "sg.gs", kind: C.INNER, want: reject},
		{name: "INNER private cannot use DNS DIRECT", host: "route.example.com", ip: "10.1.2.3", target: "DIRECT", kind: C.INNER, want: reject},
	} {
		t.Run(test.name, func(t *testing.T) {
			SetTrafficPolicy(&tunnelTestTrafficPolicy{action: test.action, proxy: test.target})
			network := test.network
			if network == 0 {
				network = C.TCP
			}
			port := test.port
			if port == 0 {
				port = 443
			}
			kind := test.kind
			if kind == 0 {
				kind = C.HTTP
			}
			host := test.host
			if test.ip != "" && host == "route.example.com" {
				host = "8.8.8.8"
			}
			m := &C.Metadata{Type: kind, NetWork: network, Host: host, DstPort: port, SpecialRules: test.special}
			if test.ip != "" {
				m.DstIP = netip.MustParseAddr(test.ip)
			}
			prefix, p, r, _, err := prepareClientRouting(m)
			if err != nil {
				t.Fatal(err)
			}
			p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
			if err != nil || p != test.want {
				t.Fatalf("got proxy=%v err=%v want=%v", p, err, test.want)
			}
		})
	}
}
