package configvalidator

// Type-only mirrors of the reviewed outboundgroup schemas. These contain no
// providers, proxy adapters or runtime initialization hooks. Source parity is
// enforced by TestPinnedGroupSchemaSourceParity.
type GroupCommonOption struct {
	Name                string   `group:"name"`
	Type                string   `group:"type"`
	Proxies             []string `group:"proxies,omitempty"`
	Use                 []string `group:"use,omitempty"`
	URL                 string   `group:"url,omitempty"`
	Interval            int      `group:"interval,omitempty"`
	TestTimeout         int      `group:"timeout,omitempty"`
	MaxFailedTimes      int      `group:"max-failed-times,omitempty"`
	EmptyFallback       string   `group:"empty-fallback,omitempty"`
	Lazy                bool     `group:"lazy,omitempty"`
	DisableUDP          bool     `group:"disable-udp,omitempty"`
	Filter              string   `group:"filter,omitempty"`
	ExcludeFilter       string   `group:"exclude-filter,omitempty"`
	ExcludeType         string   `group:"exclude-type,omitempty"`
	ExpectedStatus      string   `group:"expected-status,omitempty"`
	IncludeAll          bool     `group:"include-all,omitempty"`
	IncludeAllProxies   bool     `group:"include-all-proxies,omitempty"`
	IncludeAllProviders bool     `group:"include-all-providers,omitempty"`
	Hidden              bool     `group:"hidden,omitempty"`
	Icon                string   `group:"icon,omitempty"`
}

type SelectorOption struct {
	DefaultSelected string `group:"default-selected,omitempty"`
}

type URLTestOption struct {
	Tolerance uint16 `group:"tolerance,omitempty"`
}

type FallbackOption struct{}

type LoadBalanceOption struct {
	Strategy string `group:"strategy,omitempty"`
}
