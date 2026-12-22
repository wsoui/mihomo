package configvalidator

import (
	"context"
	"errors"
	"strings"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"gopkg.in/yaml.v3"
)

const MaxAssetBytes = 16 << 20
const MaxAssetTotalBytes = 32 << 20
const MaxAssetEntries = 128
const AssetManifestVersion = "5gpn-pinned-assets-v1"

// AssetManifest is a local bootstrap document, NOT a broker/daemon wire control.
// Its exact bytes must be pinned independently by trusted deployment metadata.
// Hashes prove consistency, never provenance. No request can install this trust.
type AssetManifest struct {
	Version    string
	Dialect    string
	Generation string
	Entries    []AssetEntry
}
type AssetEntry struct {
	ID          string
	Kind        string // proxy-provider-yaml, rule-provider-text, rule-provider-yaml, geosite-dat, or geoip-dat
	Provider    string
	Declaration string // digest of canonical plain provider declaration AST
	SHA256      string
}

// AssetSnapshot owns immutable derived metadata; no caller-owned byte/map/slice
// is retained. Only an independently admitted fixed RO bootstrap may construct it.
// The fixed worker preloads it before processing input and syscall sealing.
type AssetSnapshot struct {
	manifest      AssetManifest
	catalog       string
	leaves        map[string]string   // leaf -> provider; ownership, never order
	providerOrder map[string][]string // admitted YAML order; immutable names only
	geo           map[string]map[string]bool
	ruleBlobs     map[string][]byte
	ruleEntries   map[string]AssetEntry
}

// CatalogExpectation must come from the independently trusted broker/bootstrap,
// never the compromised daemon. Freshness requires a broker-pinned generation
// fenced through commit; wall-clock expiry is not a revision/rotation fence.
type CatalogExpectation struct {
	Digest, Generation string
}

// VerifiedAssets is a partial, exact-transaction proof. Its private state cannot
// be constructed through JSON and is not a full semantic approval receipt.
type VerifiedAssets struct {
	geodataMode         bool
	binding             Binding
	catalog, generation string
	leaves              map[string]string
	providerOrder       map[string][]string // shared immutable snapshot, not runtime adapters/types
	geo                 map[string]map[string]bool
	ruleBlobs           map[string][]byte
	ruleEntries         map[string]AssetEntry
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// LoadPinnedAssetSnapshot does no opens, DNS, providers, runtime constructors or
// signature/key processing. blobs are bytes already admitted from fixed assets,
// indexed by opaque IDs (not paths). expectedDigest is the independent trust pin.
func LoadPinnedAssetSnapshot(ctx context.Context, manifest []byte, blobs map[string][]byte, expectedDigest string) (*AssetSnapshot, error) {
	fail := errors.New("invalid or unpinned asset snapshot")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(manifest) == 0 || len(manifest) > MaxNodeBytes || !validDigest(expectedDigest) || digest(manifest) != expectedDigest {
		return nil, fail
	}
	var m AssetManifest
	if wire.Decode(manifest, &m) != nil || m.Version != AssetManifestVersion || !nameOK(m.Dialect) || !nameOK(m.Generation) || len(m.Entries) > MaxAssetEntries || len(blobs) != len(m.Entries) {
		return nil, fail
	}
	s := &AssetSnapshot{manifest: m, catalog: expectedDigest, leaves: map[string]string{}, providerOrder: map[string][]string{}, geo: map[string]map[string]bool{}, ruleBlobs: map[string][]byte{}, ruleEntries: map[string]AssetEntry{}}
	ids, providers, ruleProviders := map[string]bool{}, map[string]bool{}, map[string]bool{}
	total := 0
	for _, a := range m.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, ok := blobs[a.ID]
		total += len(b)
		if !ok || !nameOK(a.ID) || strings.ContainsAny(a.ID, "/\\") || ids[a.ID] || len(b) == 0 || len(b) > MaxAssetBytes || total > MaxAssetTotalBytes || !validDigest(a.SHA256) || digest(b) != a.SHA256 {
			return nil, fail
		}
		ids[a.ID] = true
		switch a.Kind {
		case "proxy-provider-yaml":
			if !nameOK(a.Provider) || providers[a.Provider] || !validDigest(a.Declaration) {
				return nil, fail
			}
			providers[a.Provider] = true
			doc, err := parse(b, MaxAssetBytes)
			if err != nil {
				return nil, fail
			}
			root := doc.Content[0]
			seq := field(root, "proxies")
			if len(root.Content) != 2 || seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 || len(seq.Content) > MaxStaticNodes {
				return nil, fail
			}
			// Copy names during the admitted YAML walk, never reconstruct order
			// from the ownership index or retain caller-owned buffers.
			order := make([]string, 0, len(seq.Content))
			for _, n := range seq.Content {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				name, e := scalar(field(n, "name"))
				typ, t := scalar(field(n, "type"))
				if e != nil || t != nil || !nameOK(name) || reservedName(name) || !staticLeaf(typ) || s.leaves[name] != "" {
					return nil, fail
				}
				// Membership only; constructor equivalence remains a
				// separate approval gate, including unchanged legacy protocol types.
				if field(n, "dialer-proxy") != nil {
					return nil, errors.New("provider leaf dialer evidence unsupported")
				}
				s.leaves[name] = a.Provider
				order = append(order, name)
			}
			s.providerOrder[a.Provider] = order
		case "geosite-dat", "geoip-dat":
			if a.Provider != "" || a.Declaration != "" || s.geo[a.Kind] != nil {
				return nil, fail
			}
			entries, err := geoDataEntries(ctx, b, a.Kind)
			if err != nil {
				return nil, err
			}
			s.geo[a.Kind] = entries
		case "rule-provider-text", "rule-provider-yaml":
			if !nameOK(a.Provider) || ruleProviders[a.Provider] || !validDigest(a.Declaration) || a.ID == FixedAssetManifest {
				return nil, fail
			}
			ruleProviders[a.Provider] = true
			s.ruleEntries[a.Provider] = a
			s.ruleBlobs[a.Provider] = append([]byte(nil), b...)
		default:
			return nil, fail
		}
	}
	// Do not retain the exported manifest entry backing array.
	s.manifest.Entries = append([]AssetEntry(nil), m.Entries...)
	return s, nil
}

func declarationDigest(n *yaml.Node) (string, error) {
	b, e := encode(n)
	if e != nil {
		return "", e
	}
	return digest(b), nil
}

// VerifyAssetEvidence binds every provider declaration and fixed asset digest
// to exact baseline/candidate/operation/policy/dialect and fresh pinned catalog.
// It certifies only supported snapshot membership and geodata availability.
func VerifyAssetEvidence(ctx context.Context, r Request, s *AssetSnapshot, expected CatalogExpectation) (*VerifiedAssets, error) {
	fail := errors.New("asset evidence missing, stale or mismatched")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(r.Baseline) > MaxConfigBytes || len(r.Candidate) > MaxConfigBytes || len(r.Operation) > MaxFrame {
		return nil, fail
	}
	if s == nil || r.Binding.AssetCatalog != expected.Digest || r.Binding.AssetGeneration != expected.Generation || expected.Digest != s.catalog || expected.Generation != s.manifest.Generation || r.Binding.Dialect != s.manifest.Dialect || r.Binding.Policy != Policy || digest(r.Baseline) != r.Binding.Baseline || digest(r.Candidate) != r.Binding.Candidate || digest(r.Operation) != r.Binding.Operation {
		return nil, fail
	}
	old, e := parse(r.Baseline, MaxConfigBytes)
	if e != nil {
		return nil, fail
	}
	next, e := parse(r.Candidate, MaxConfigBytes)
	if e != nil {
		return nil, fail
	}
	a, b := field(old.Content[0], "proxy-providers"), field(next.Content[0], "proxy-providers")
	if !sameTree(a, b) {
		return nil, fail
	}
	entries := map[string]AssetEntry{}
	for _, entry := range s.manifest.Entries {
		if entry.Kind == "proxy-provider-yaml" {
			entries[entry.Provider] = entry
		}
	}
	if a != nil {
		if a.Kind != yaml.MappingNode || len(a.Content)/2 != len(entries) {
			return nil, fail
		}
		for i := 0; i < len(a.Content); i += 2 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name, decl := a.Content[i].Value, a.Content[i+1]
			entry, ok := entries[name]
			if !ok {
				return nil, fail
			}
			hash, e := declarationDigest(decl)
			if e != nil || hash != entry.Declaration {
				return nil, fail
			}
			// Exact conservative subset: no membership-changing transforms, encrypted
			// caches, subscriptions, inline fallback payload or caller-selected parser.
			allowed := map[string]bool{"type": true, "path": true, "url": true, "interval": true, "size-limit": true, "health-check": true, "header": true, "proxy": true}
			if decl.Kind != yaml.MappingNode {
				return nil, fail
			}
			for j := 0; j < len(decl.Content); j += 2 {
				if !allowed[decl.Content[j].Value] {
					return nil, errors.New("provider snapshot transformation unsupported")
				}
			}
			typ, e := scalar(field(decl, "type"))
			if e != nil || (typ != "file" && typ != "http") {
				return nil, errors.New("provider snapshot vehicle unsupported")
			}
		}
	} else if len(entries) != 0 {
		return nil, fail
	}
	// A name must identify one real leaf, not collide with a group/static/builtin.
	oldRules, newRules := field(old.Content[0], "rule-providers"), field(next.Content[0], "rule-providers")
	if !sameTree(oldRules, newRules) {
		return nil, fail
	}
	if err := checkRuleProviderOptions(ctx, next.Content[0], s); err != nil {
		return nil, fail
	}
	for _, root := range []*yaml.Node{old.Content[0], next.Content[0]} {
		for _, key := range []string{"proxies", "proxy-groups"} {
			seq := field(root, key)
			if seq == nil || seq.Kind != yaml.SequenceNode {
				return nil, fail
			}
			for _, n := range seq.Content {
				name, e := scalar(field(n, "name"))
				if e != nil || s.leaves[name] != "" {
					return nil, errors.New("ambiguous provider leaf name")
				}
			}
		}
	}
	geodataMode := false
	if mode := field(next.Content[0], "geodata-mode"); mode != nil {
		if mode.Kind != yaml.ScalarNode || mode.Tag != "!!bool" {
			return nil, fail
		}
		geodataMode = strings.EqualFold(mode.Value, "true")
	}
	return &VerifiedAssets{geodataMode: geodataMode, binding: r.Binding, catalog: s.catalog, generation: s.manifest.Generation, leaves: s.leaves, providerOrder: s.providerOrder, geo: s.geo}, nil
}

// CheckTransaction checks the independent AST delta, changed options, references
// and supported geodata availability. It intentionally does NOT return a Verdict.
// Caller must verify freshness immediately before this call and publication;
// the future broker handoff must fence asset generation over the transaction.
func (v *VerifiedAssets) CheckTransaction(ctx context.Context, r Request, current CatalogExpectation) error {
	return v.checkTransactionCoverage(ctx, r, current, nil)
}

func (v *VerifiedAssets) checkTransactionCoverage(ctx context.Context, r Request, current CatalogExpectation, coverage *membershipCoverage) error {
	if coverage != nil {
		*coverage = membershipCoverage{}
	}
	if !v.matches(r) || current.Digest != v.catalog || current.Generation != v.generation {
		return errors.New("asset transaction binding mismatch")
	}
	changed, err := checkBoundOperationAssets(ctx, r, v)
	if err != nil {
		return err
	}
	if err = checkChangedOptions(ctx, changed); err != nil {
		return err
	}
	return checkReferencesCoverage(ctx, r.Candidate, v, coverage)
}

func (v *VerifiedAssets) matches(r Request) bool {
	return v != nil && len(r.Baseline) <= MaxConfigBytes && len(r.Candidate) <= MaxConfigBytes && len(r.Operation) <= MaxFrame && v.binding == r.Binding && r.Binding.AssetCatalog == v.catalog && r.Binding.AssetGeneration == v.generation && v.catalog != "" && digest(r.Baseline) == v.binding.Baseline && digest(r.Candidate) == v.binding.Candidate && digest(r.Operation) == v.binding.Operation
}

func (v *VerifiedAssets) checkGeo(typ, payload string) error {
	kind := ""
	switch typ {
	case "GEOSITE":
		kind = "geosite-dat"
	case "GEOIP", "SRC-GEOIP":
		kind = "geoip-dat"
	case "IP-ASN", "SRC-IP-ASN":
		return errors.New("trusted ASN asset format not implemented")
	default:
		return nil
	}
	selector := strings.ToLower(strings.TrimPrefix(payload, "!"))
	if kind == "geoip-dat" && selector == "lan" {
		return nil
	} // pinned GEOIP lan is asset-independent
	if kind == "geoip-dat" && (v == nil || !v.geodataMode) {
		return errors.New("trusted MMDB asset format not implemented")
	}
	if kind == "geosite-dat" {
		selector = strings.TrimSpace(selector)
	}
	if strings.Contains(selector, "@") {
		return errors.New("geosite attribute evidence unsupported")
	}
	if v == nil || !v.geo[kind][selector] {
		return errors.New("trusted geodata entry unavailable")
	}
	return nil
}
