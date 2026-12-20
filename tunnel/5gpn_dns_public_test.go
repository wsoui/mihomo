package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
)

// A strict public-fixture allowlist isolates tunnel tests without importing
// product code back into tunnel (an import cycle). The actual injected product
// predicate is separately covered by 5gpn/netguard and product wiring tests.
func dnsPublicFixtures(t *testing.T) {
	t.Helper()
	oldPolicy, oldGateway, oldHosts := extensionEgressAddressPolicy.Load(), managedGatewaySource.Load(), resolver.DefaultHosts
	t.Cleanup(func() {
		extensionEgressAddressPolicy.Store(oldPolicy)
		managedGatewaySource.Store(oldGateway)
		resolver.DefaultHosts = oldHosts
	})
	SetExtensionEgressAddressPolicy(func(a netip.Addr) bool {
		return a.Zone() == "" && !a.Is4In6() && (a == netip.MustParseAddr("8.8.8.8") || a == netip.MustParseAddr("1.1.1.1") || a == netip.MustParseAddr("9.9.9.9") || a == netip.MustParseAddr("2606:4700:4700::1111"))
	})
	SetManagedGatewaySource(func() netip.Addr { return netip.MustParseAddr("9.9.9.9") })
	hosts := trie.New[resolver.HostValue]()
	for name, addresses := range map[string][]string{
		"route.example.com": {"8.8.8.8"}, "console.example.com": {"127.0.0.1"},
		"public.example.com": {"8.8.8.8"}, "mixed.example.com": {"8.8.8.8", "10.1.2.3"},
		"gateway.example.com": {"9.9.9.9"}, "private.example.com": {"fc00::1"},
	} {
		ips := []netip.Addr{}
		for _, s := range addresses {
			ips = append(ips, netip.MustParseAddr(s))
		}
		v, err := resolver.NewHostValueByIPs(ips)
		if err != nil {
			t.Fatal(err)
		}
		if err = hosts.Insert(name, v); err != nil {
			t.Fatal(err)
		}
	}
	v, err := resolver.NewHostValueByDomain("private.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err = hosts.Insert("alias.example.com", v); err != nil {
		t.Fatal(err)
	}
	resolver.DefaultHosts = resolver.NewHosts(hosts)
}

func TestDNSPublicAddressScopeAndActualDialIdentity(t *testing.T) {
	dnsPublicFixtures(t)
	gateway := netip.MustParseAddr("9.9.9.9")
	for _, target := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.169.254", "0.0.0.0", "::", "::1", "fc00::1", "fe80::1", "ff02::1", "100.64.0.1", "::ffff:8.8.8.8", "2001:db8::1", "9.9.9.9"} {
		t.Run(target, func(t *testing.T) {
			m := &C.Metadata{Host: target, SniffHost: "public.example.com", DstPort: 443}
			if ip, err := dnsClientPublicAddress(m, gateway); err == nil {
				t.Fatalf("unsafe actual Host %s accepted: %s", target, ip)
			}
			m.Host = "public.example.com"
			m.DstIP = netip.MustParseAddr(target)
			if ip, err := dnsClientPublicAddress(m, gateway); err == nil {
				t.Fatalf("unsafe supplied DstIP %s accepted: %s", target, ip)
			}
		})
	}
	for _, host := range []string{"mixed.example.com", "gateway.example.com", "private.example.com", "alias.example.com"} {
		if ip, err := dnsClientPublicAddress(&C.Metadata{Host: host}, gateway); err == nil {
			t.Fatalf("unsafe hosts/alias %s accepted: %s", host, ip)
		}
	}
	for _, host := range []string{"8.8.8.8", "2606:4700:4700::1111", "public.example.com"} {
		ip, err := dnsClientPublicAddress(&C.Metadata{Host: host, SniffHost: "private.example.com"}, gateway)
		if err != nil || !ip.IsValid() {
			t.Fatalf("public actual dial host %s: ip=%s err=%v", host, ip, err)
		}
	}
	if _, err := dnsClientPublicAddress(&C.Metadata{SniffHost: "public.example.com"}, gateway); err == nil {
		t.Fatal("sniff identity substituted for absent dial destination")
	}
}

// Embedding delegates unused methods while preventing every external DNS call.
type dnsPublicTestResolver struct {
	resolver.Resolver
	addresses []netip.Addr
	err       error
	calls     int
}

func (r *dnsPublicTestResolver) Invalid() bool { return true }
func (r *dnsPublicTestResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.calls++
	return r.addresses, r.err
}
func (r *dnsPublicTestResolver) LookupIPv4(ctx context.Context, h string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, h)
}

func TestDNSPublicResolutionFailsClosedAndPinsOneSnapshot(t *testing.T) {
	dnsPublicFixtures(t)
	old := resolver.DefaultResolver
	defer func() { resolver.DefaultResolver = old }()
	for _, test := range []struct {
		name    string
		ips     []netip.Addr
		err     error
		allowed bool
	}{
		{name: "failure", err: errors.New("unavailable")},
		{name: "empty"},
		{name: "mixed", ips: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("fc00::1")}},
		{name: "gateway", ips: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")}},
		{name: "public", ips: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, allowed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := &dnsPublicTestResolver{addresses: test.ips, err: test.err}
			resolver.DefaultResolver = r
			ip, err := dnsClientPublicAddress(&C.Metadata{Host: "uncached.example.com"}, netip.MustParseAddr("9.9.9.9"))
			if (err == nil) != test.allowed || r.calls != 1 {
				t.Fatalf("ip=%s err=%v calls=%d", ip, err, r.calls)
			}
			if test.allowed {
				r.addresses = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
				dial := dnsClientDialMetadata(&C.Metadata{Host: "uncached.example.com", DstPort: 443}, &clientRulePrefix{dnsTarget: "DIRECT", dnsAddress: ip})
				if dial.Host != "" || dial.DstIP != ip || r.calls != 1 {
					t.Fatalf("handoff rebound: %+v calls=%d", dial, r.calls)
				}
			}
		})
	}
}
