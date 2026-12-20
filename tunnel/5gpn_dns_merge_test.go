package tunnel

import (
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"
)

func TestDNSClientEgressUsesProtectedPrefixAndDirect(t *testing.T) {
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

	for _, target := range []string{"DIRECT", "sg.gs"} {
		for _, host := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "0.0.0.0", "169.254.169.254", "100.64.0.1", "::", "::1", "fc00::1", "fe80::1", "::ffff:8.8.8.8", "9.9.9.9", "mixed.example.com", "alias.example.com"} {
			t.Run("public-only "+target+" "+host, func(t *testing.T) {
				SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: target})
				m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: host, SniffHost: "public.example.com", DstPort: 443}
				prefix, p, r, _, err := prepareClientRouting(m)
				if err != nil {
					t.Fatal(err)
				}
				p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
				if err != nil || p != reject {
					t.Fatalf("non-public DNS override: %v %v", p, err)
				}
			})
		}
	}

	for _, target := range []string{"DIRECT", "sg.gs"} {
		t.Run("pinned handoff "+target, func(t *testing.T) {
			SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: target})
			m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: "public.example.com", DstPort: 443}
			prefix, p, r, _, err := prepareClientRouting(m)
			if err != nil {
				t.Fatal(err)
			}
			// Hosts changes between authorization and handoff cannot rebind the
			// checked public destination, even when DIRECT is the target.
			oldHosts := resolver.DefaultHosts
			hosts := trie.New[resolver.HostValue]()
			v, _ := resolver.NewHostValueByIPs([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
			_ = hosts.Insert("public.example.com", v)
			resolver.DefaultHosts = resolver.NewHosts(hosts)
			defer func() { resolver.DefaultHosts = oldHosts }()
			p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
			if err != nil || p.Name() != target {
				t.Fatalf("route %v %v", p, err)
			}
			for _, network := range []C.NetWork{C.TCP, C.UDP} {
				m.NetWork = network
				dial := dnsClientDialMetadata(m, prefix)
				if dial.Host != "" || dial.RemoteAddress() != "8.8.8.8:443" || m.Host != "public.example.com" {
					t.Fatalf("unpinned dial: %+v", dial)
				}
			}
		})
	}
	for _, mutation := range []string{"target removal", "target retyped", "config epoch", "gateway change", "gateway withdrawal", "policy withdrawal", "DNS claim withdrawal", "missing REJECT"} {
		t.Run("final use "+mutation, func(t *testing.T) {
			SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: "sg.gs"})
			m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: "public.example.com", DstPort: 443}
			prefix, p, r, _, err := prepareClientRouting(m)
			if err != nil {
				t.Fatal(err)
			}
			oldAddressPolicy := extensionEgressAddressPolicy.Load()
			oldGateway := managedGatewaySource.Load()
			defer func() {
				extensionEgressAddressPolicy.Store(oldAddressPolicy)
				managedGatewaySource.Store(oldGateway)
				configMux.Lock()
				proxies["sg.gs"] = node
				proxies["REJECT"] = reject
				configMux.Unlock()
			}()
			switch mutation {
			case "DNS claim withdrawal":
				SetTrafficPolicy(&tunnelTestTrafficPolicy{})
			case "target retyped":
				configMux.Lock()
				proxies["sg.gs"] = &tunnelTestProxy{name: "sg.gs", type_: C.Selector, udp: true}
				configMux.Unlock()
			case "gateway withdrawal":
				SetManagedGatewaySource(nil)
			case "target removal":
				configMux.Lock()
				delete(proxies, "sg.gs")
				configMux.Unlock()
			case "config epoch":
				routingConfigEpoch.Add(1)
			case "gateway change":
				SetManagedGatewaySource(func() netip.Addr { return netip.MustParseAddr("8.8.8.8") })
			case "policy withdrawal":
				SetExtensionEgressAddressPolicy(nil)
			case "missing REJECT":
				configMux.Lock()
				delete(proxies, "sg.gs")
				delete(proxies, "REJECT")
				configMux.Unlock()
			}
			p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
			if mutation == "missing REJECT" {
				if err == nil || p != nil {
					t.Fatalf("missing REJECT: %v %v", p, err)
				}
				return
			}
			if err != nil || p != reject {
				t.Fatalf("not fail closed: %v %v", p, err)
			}
		})
	}

	t.Run("resolved public address still obeys operator IP REJECT", func(t *testing.T) {
		SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: "DIRECT"})
		ipReject := parse("IP-CIDR", "8.8.8.8/32", "REJECT", "no-resolve")
		configMux.Lock()
		rules = []C.Rule{panel, ipReject, private, guard, fallback}
		refreshFixedClientBoundaryLocked()
		routingConfigEpoch.Add(1)
		configMux.Unlock()
		defer func() {
			configMux.Lock()
			rules = []C.Rule{panel, private, guard, fallback}
			refreshFixedClientBoundaryLocked()
			routingConfigEpoch.Add(1)
			configMux.Unlock()
		}()
		m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: "8.8.8.8", DstPort: 443}
		prefix, p, r, _, err := prepareClientRouting(m)
		if err != nil {
			t.Fatal(err)
		}
		p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
		if err != nil || p != reject {
			t.Fatalf("post-resolution prefix bypass: %v %v", p, err)
		}
	})

	// Both dial Host and SniffHost retain the default management boundary.
	for _, pair := range [][2]string{{"console.example.com", "public.example.com"}, {"public.example.com", "console.example.com"}} {
		SetTrafficPolicy(&tunnelTestTrafficPolicy{proxy: "sg.gs"})
		m := &C.Metadata{Type: C.HTTP, NetWork: C.TCP, Host: pair[0], SniffHost: pair[1], DstPort: 443}
		prefix, p, r, _, err := prepareClientRouting(m)
		if err != nil {
			t.Fatal(err)
		}
		p, _, err = resolvePreparedClientRouting(m, prefix, p, r)
		if err != nil || p != direct || prefix.dnsTarget != "" {
			t.Fatalf("management identity lost: %v %v", p, err)
		}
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
