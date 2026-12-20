package tunnel

import (
	"context"
	"errors"
	"net/netip"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

// DNS client egress is an explicit public-origin-only fork contract. It does
// not reorder or bypass the operator safety prefix, grant extension authority,
// or authorize the destination named by a sniffed host in place of the actual
// dial host. The latter distinction matters when override-destination is off.
func prepareDNSClientRouting(metadata *C.Metadata, target string) (*clientRulePrefix, C.Proxy, C.Rule, bool, error) {
	actualTarget := metadata.Clone() // prefix helpers may rewrite DstIP from hosts
	state, err := resolveClientRulePrefix(metadata)
	if err != nil {
		return nil, nil, nil, true, err
	}
	// RuleHost prefers SniffHost. Preserve management protection for BOTH
	// identities; a sniffed alias cannot hide the actual management dial host.
	if metadata.Host != "" && metadata.Host != metadata.RuleHost() {
		actual := metadata.Clone()
		actual.SniffHost = ""
		other, otherErr := resolveClientRulePrefix(actual)
		if otherErr != nil || other.epoch != state.epoch {
			return nil, nil, nil, true, errors.New("DNS client safety prefix changed")
		}
		if other.matched && (!state.matched || other.proxy.Type() == C.Reject || other.proxy.Type() == C.RejectDrop) {
			state = other
		}
	}
	if state.matched {
		return &state, state.proxy, state.rule, true, nil
	}
	state.dnsTarget = target
	if target == "" {
		state.dnsTarget = "REJECT"
	}
	gateway, ready := managedGatewaySnapshot()
	if !ready {
		state.dnsTarget = "REJECT"
		return &state, nil, nil, true, nil
	}
	address, err := dnsClientPublicAddress(actualTarget, gateway)
	if err != nil {
		state.dnsTarget = "REJECT"
	} else {
		// A no-resolve prefix may only become applicable after origin lookup.
		// Re-evaluate with the pinned IP and no helper hosts rewrite.
		for _, host := range []string{actualTarget.RuleHost(), actualTarget.Host} {
			checked := actualTarget.Clone()
			checked.Host, checked.SniffHost, checked.DstIP = "", host, address
			resolved, checkErr := resolveClientRulePrefix(checked)
			if checkErr != nil || resolved.epoch != state.epoch {
				return nil, nil, nil, true, errors.New("DNS client safety prefix changed during origin lookup")
			}
			if resolved.matched {
				return &resolved, resolved.proxy, resolved.rule, true, nil
			}
		}
		state.dnsAddress, state.dnsGateway = address, gateway
	}
	return &state, nil, nil, true, nil
}

func dnsClientPublicAddress(metadata *C.Metadata, gateway netip.Addr) (netip.Addr, error) {
	allowed := func(address netip.Addr) bool {
		return extensionEgressAddressAllowed(address) && !managedGatewayTarget(address, gateway)
	}
	// Check the supplied address even if Host will be resolved below. Neither
	// sniffing nor an egress hint may launder a private/gateway socket target.
	if metadata.DstIP.IsValid() && !allowed(metadata.DstIP) {
		return netip.Addr{}, errors.New("DNS client target address is not public")
	}
	host := metadata.Host
	if host == "" {
		if allowed(metadata.DstIP) {
			return metadata.DstIP, nil
		}
		return netip.Addr{}, errors.New("DNS client target has no public dial address")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if allowed(address) {
			return address, nil
		}
		return netip.Addr{}, errors.New("DNS client literal target is not public")
	}
	// Follow the same operator hosts aliases as ordinary dialing, but inspect
	// ALL returned addresses, not a random hosts entry. Then pin the checked IP
	// for both DIRECT and real proxy outbounds: no second DNS/hosts lookup at
	// the outbound handoff can rebind this authorization to a private address.
	if node, ok := resolver.DefaultHosts.Search(host, true); ok {
		host = node.Domain
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	defer cancel()
	addresses, err := resolver.LookupIP(ctx, host)
	if err != nil || len(addresses) == 0 {
		return netip.Addr{}, errors.New("DNS client origin resolution unavailable")
	}
	selected := netip.Addr{}
	for _, address := range addresses {
		if !allowed(address) {
			return netip.Addr{}, errors.New("DNS client origin includes a non-public or gateway address")
		}
		if !selected.IsValid() || (address.Is4() && !selected.Is4()) {
			selected = address
		}
	}
	return selected, nil
}

func resolveDNSClientRouting(metadata *C.Metadata, prefix clientRulePrefix) (C.Proxy, C.Rule, error) {
	gateway, ready := managedGatewaySnapshot()
	target := prefix.dnsTarget
	policy := trafficPolicy.Load()
	if policy == nil {
		target = "REJECT"
	} else if current, claimed := (*policy).RouteClientProxy(metadata); !claimed || current != target || (*policy).RouteClient(metadata) != C.ClientRouteNone {
		target = "REJECT"
	}
	configMux.RLock()
	defer configMux.RUnlock()
	if target != "REJECT" && (!ready || gateway != prefix.dnsGateway ||
		!clientRulePrefixCurrent(prefix) || !extensionEgressAddressAllowed(prefix.dnsAddress) ||
		managedGatewayTarget(prefix.dnsAddress, gateway)) {
		target = "REJECT"
	}
	proxy := proxies[target]
	if target != "REJECT" && (proxy == nil ||
		!(clientRouteProxySelectable(proxy.Type()) || (target == "DIRECT" && proxy.Type() == C.Direct))) {
		target = "REJECT"
		proxy = proxies[target]
	}
	if proxy == nil || (target == "REJECT" && proxy.Type() != C.Reject) {
		return nil, nil, errors.New("DNS client route or fail-closed REJECT adapter unavailable")
	}
	return proxy, nil, nil
}

func dnsClientDialMetadata(metadata *C.Metadata, prefix *clientRulePrefix) *C.Metadata {
	if prefix == nil || prefix.dnsTarget == "" || !prefix.dnsAddress.IsValid() {
		return metadata
	}
	pinned := metadata.Clone()
	pinned.Host = ""
	pinned.DstIP = prefix.dnsAddress
	pinned.DNSMode = C.DNSNormal
	return pinned
}
