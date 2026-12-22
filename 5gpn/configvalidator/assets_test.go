package configvalidator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func protoBytes(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), b)
}
func protoInt(n protowire.Number, i uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), i)
}
func syntheticGeo(kind string) []byte {
	var payload []byte
	if kind == "geoip-dat" {
		payload = append(protoBytes(1, []byte{192, 0, 2, 0}), protoInt(2, 24)...)
	} else {
		payload = append(protoInt(1, 3), protoBytes(2, []byte("example.invalid"))...)
	}
	return protoBytes(1, append(protoBytes(1, []byte("synthetic")), protoBytes(2, payload)...))
}
func assetFixture(t *testing.T) (Request, AssetManifest, map[string][]byte, CatalogExpectation) {
	t.Helper()
	baseline := `proxy-providers:
 p: {type: file, path: /never-open/provider.yaml}
proxies: [{name: alpha, type: http, server: example.invalid, port: 80}]
proxy-groups: [{name: Proxies, type: select, proxies: [alpha], use: [p]}]
rules: ['MATCH,alpha']
`
	op := operationEnvelope{Kind: "fallback.set"}
	op.Payload.Group = "remote"
	r := semanticRequest(t, baseline, strings.Replace(baseline, "MATCH,alpha", "MATCH,remote", 1), op)
	doc, e := parse(r.Baseline, MaxConfigBytes)
	if e != nil {
		t.Fatal(e)
	}
	dh, e := declarationDigest(field(field(doc.Content[0], "proxy-providers"), "p"))
	if e != nil {
		t.Fatal(e)
	}
	blobs := map[string][]byte{"p-cache": []byte("proxies: [{name: remote, type: http, server: provider.invalid, port: 80}]\n"), "geo-sites": syntheticGeo("geosite-dat"), "geo-ips": syntheticGeo("geoip-dat")}
	m := AssetManifest{Version: AssetManifestVersion, Dialect: "test-build", Generation: "synthetic-generation-1", Entries: []AssetEntry{
		{ID: "p-cache", Kind: "proxy-provider-yaml", Provider: "p", Declaration: dh, SHA256: digest(blobs["p-cache"])},
		{ID: "geo-sites", Kind: "geosite-dat", SHA256: digest(blobs["geo-sites"])},
		{ID: "geo-ips", Kind: "geoip-dat", SHA256: digest(blobs["geo-ips"])},
	}}
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	r.Binding.AssetCatalog = digest(raw)
	r.Binding.AssetGeneration = m.Generation
	return r, m, blobs, CatalogExpectation{Digest: digest(raw), Generation: m.Generation}
}
func loadAssets(t *testing.T, m AssetManifest, b map[string][]byte) *AssetSnapshot {
	t.Helper()
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	s, e := LoadPinnedAssetSnapshot(context.Background(), raw, b, digest(raw))
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestPinnedAssetsProviderFallbackAndGeneration(t *testing.T) {
	ctx := context.Background()
	r, m, blobs, expected := assetFixture(t)
	snapshot := loadAssets(t, m, blobs)
	proof, err := VerifyAssetEvidence(ctx, r, snapshot, expected)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkBoundOperation(ctx, r); err == nil {
		t.Fatal("default path trusted provider assertion")
	}
	if err := proof.CheckTransaction(ctx, r, expected); err != nil {
		t.Fatal(err)
	}
	if v, err := Validate(ctx, r); err == nil || v.Approved {
		t.Fatal("partial asset evidence enabled production approval")
	}
	// Mutating source buffers after bootstrap cannot mutate the snapshot's index.
	copy(blobs["p-cache"], []byte("malicious"))
	snapshot.manifest.Entries[0].ID = "internal-only-test"
	if err := proof.CheckTransaction(ctx, r, expected); err != nil {
		t.Fatal("retained caller buffer", err)
	}
	for _, tc := range []struct {
		name   string
		expect CatalogExpectation
	}{
		{"generation-rotated", CatalogExpectation{expected.Digest, "synthetic-generation-2"}},
		{"digest-rotated", CatalogExpectation{strings.Repeat("0", 64), expected.Generation}},
		{"missing-pins", CatalogExpectation{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyAssetEvidence(ctx, r, snapshot, tc.expect); err == nil {
				t.Fatal("stale catalog admitted")
			}
			if err := proof.CheckTransaction(ctx, r, tc.expect); err == nil {
				t.Fatal("proof reuse after rotation")
			}
		})
	}
}

func TestAssetsExactBindingsAndDeclarations(t *testing.T) {
	ctx := context.Background()
	r, m, b, expected := assetFixture(t)
	s := loadAssets(t, m, b)
	for _, part := range []string{"baseline", "candidate", "operation", "policy", "dialect"} {
		t.Run(part, func(t *testing.T) {
			bad := r
			switch part {
			case "baseline":
				bad.Baseline = append([]byte("# changed bytes\n"), r.Baseline...)
				// Hash is intentionally not rebound: catalogs are reusable across
				// transactions; the proof itself binds exact transaction bytes.
			case "candidate":
				bad.Candidate = []byte(strings.Replace(string(r.Candidate), "provider.yaml", "changed.yaml", 1))
				bad.Binding.Candidate = digest(bad.Candidate)
			case "operation":
				bad.Operation = []byte(`{"Kind":"nodes.delete"}`)
			case "policy":
				bad.Binding.Policy = "other"
			case "dialect":
				bad.Binding.Dialect = "other"
			}
			if _, err := VerifyAssetEvidence(ctx, bad, s, expected); err == nil {
				t.Fatal("mismatched binding accepted")
			}
		})
	}
	// Independently pinned catalog still cannot override exact declaration bytes.
	m.Entries[0].Declaration = strings.Repeat("0", 64)
	raw, _ := json.Marshal(m)
	expected.Digest = digest(raw)
	if _, err := VerifyAssetEvidence(ctx, r, loadAssets(t, m, b), expected); err == nil {
		t.Fatal("wrong declaration accepted")
	}
}

func TestAssetBootstrapRejectsUnpinnedMalformedAndTransformed(t *testing.T) {
	ctx := context.Background()
	_, m, b, _ := assetFixture(t)
	raw, _ := json.Marshal(m)
	if _, err := LoadPinnedAssetSnapshot(ctx, raw, b, strings.Repeat("0", 64)); err == nil {
		t.Fatal("unpinned manifest")
	}
	if _, err := LoadPinnedAssetSnapshot(ctx, append(raw[:len(raw)-1], []byte(`,"Version":"other"}`)...), b, digest(raw)); err == nil {
		t.Fatal("duplicate control")
	}
	b["p-cache"][0] = '!'
	if _, err := LoadPinnedAssetSnapshot(ctx, raw, b, digest(raw)); err == nil {
		t.Fatal("stale asset digest")
	}
	for _, payload := range []string{
		"proxies: [{name: remote, type: select}]",
		"proxies: [{name: DIRECT, type: http}]",
		"proxies: [{name: remote, type: http}, {name: remote, type: http}]",
		"proxies: [{name: remote, type: http, dialer-proxy: alpha}]",
		"proxies: [*caller-alias]",
	} {
		_, m, b, _ := assetFixture(t)
		b["p-cache"] = []byte(payload)
		m.Entries[0].SHA256 = digest(b["p-cache"])
		raw, _ := json.Marshal(m)
		if _, err := LoadPinnedAssetSnapshot(ctx, raw, b, digest(raw)); err == nil {
			t.Fatal("unsupported provider snapshot accepted")
		}
	}
	for _, extra := range []string{", filter: remote", ", override: {additional-prefix: changed}", ", age-secret-key: synthetic"} {
		r, m, b, expect := assetFixture(t)
		r.Baseline = []byte(strings.Replace(string(r.Baseline), "provider.yaml}", "provider.yaml"+extra+"}", 1))
		r.Candidate = []byte(strings.Replace(string(r.Candidate), "provider.yaml}", "provider.yaml"+extra+"}", 1))
		r.Binding.Baseline = digest(r.Baseline)
		r.Binding.Candidate = digest(r.Candidate)
		doc, _ := parse(r.Baseline, MaxConfigBytes)
		m.Entries[0].Declaration, _ = declarationDigest(field(field(doc.Content[0], "proxy-providers"), "p"))
		raw, _ := json.Marshal(m)
		expect.Digest = digest(raw)
		r.Binding.AssetCatalog = expect.Digest
		if _, err := VerifyAssetEvidence(ctx, r, loadAssets(t, m, b), expect); err == nil {
			t.Fatal("transform not accounted for")
		}
	}
}

func TestProviderLeafAmbiguityAndEvidenceReuse(t *testing.T) {
	ctx := context.Background()
	r, m, b, expect := assetFixture(t)
	proof, err := VerifyAssetEvidence(ctx, r, loadAssets(t, m, b), expect)
	if err != nil {
		t.Fatal(err)
	}
	bad := r
	bad.Candidate = append([]byte("# reformat\n"), r.Candidate...)
	bad.Binding.Candidate = digest(bad.Candidate)
	if err := proof.CheckTransaction(ctx, bad, expect); err == nil {
		t.Fatal("cross transaction proof reuse")
	}
	for _, name := range []string{"alpha", "Proxies"} {
		r, m, b, expect := assetFixture(t)
		b["p-cache"] = []byte("proxies: [{name: " + name + ", type: http}]")
		m.Entries[0].SHA256 = digest(b["p-cache"])
		raw, _ := json.Marshal(m)
		expect.Digest = digest(raw)
		r.Binding.AssetCatalog = expect.Digest
		if _, err := VerifyAssetEvidence(ctx, r, loadAssets(t, m, b), expect); err == nil {
			t.Fatal("ambiguous provider leaf")
		}
	}
}

func TestPinnedGeodataAvailabilityNestedAndStale(t *testing.T) {
	ctx := context.Background()
	for _, rule := range []struct {
		payload string
		ok      bool
	}{
		{"AND,((GEOSITE,synthetic),(GEOIP,synthetic)),alpha", true},
		{"GEOSITE,missing,alpha", false}, {"GEOIP,missing,alpha", false},
		{"GEOSITE,synthetic,alpha", true},
		{"GEOSITE,synthetic@ads,alpha", false}, {"IP-ASN,12345,alpha", false},
	} {
		r, m, b, expect := assetFixture(t)
		if strings.Contains(rule.payload, "GEOIP,synthetic") {
			r.Baseline = []byte(strings.Replace(string(r.Baseline), "proxy-groups:", "geodata-mode: true\nproxy-groups:", 1))
			r.Candidate = []byte(strings.Replace(string(r.Candidate), "proxy-groups:", "geodata-mode: true\nproxy-groups:", 1))
			r.Binding.Baseline = digest(r.Baseline)
			r.Binding.Candidate = digest(r.Candidate)
			raw, _ := json.Marshal(m)
			expect.Digest = digest(raw)
			r.Binding.AssetCatalog = expect.Digest
		}
		r.Baseline = []byte(strings.Replace(string(r.Baseline), "rules: [", "rules: ['"+rule.payload+"',", 1))
		r.Candidate = []byte(strings.Replace(string(r.Candidate), "rules: [", "rules: ['"+rule.payload+"',", 1))
		r.Binding.Baseline = digest(r.Baseline)
		r.Binding.Candidate = digest(r.Candidate)
		raw, _ := json.Marshal(m)
		expect.Digest = digest(raw)
		r.Binding.AssetCatalog = expect.Digest
		proof, err := VerifyAssetEvidence(ctx, r, loadAssets(t, m, b), expect)
		if err != nil {
			t.Fatal(err)
		}
		if err := proof.CheckTransaction(ctx, r, expect); (err == nil) != rule.ok {
			t.Fatal(rule.payload, err)
		}
	}
	// Omitted protobuf scalars have the pinned proto3 default values.
	defaultSite := protoBytes(1, []byte("synthetic"))
	defaultSite = append(defaultSite, protoBytes(2, protoBytes(2, []byte("default-full.example")))...)
	if _, err := geoDataEntries(ctx, protoBytes(1, defaultSite), "geosite-dat"); err != nil {
		t.Fatal("proto3 default full-domain type rejected", err)
	}
	defaultIP := protoBytes(1, []byte("synthetic"))
	defaultIP = append(defaultIP, protoBytes(2, protoBytes(1, []byte{192, 0, 2, 0}))...)
	if _, err := geoDataEntries(ctx, protoBytes(1, defaultIP), "geoip-dat"); err != nil {
		t.Fatal("proto3 default CIDR prefix rejected", err)
	}
	for _, kind := range []string{"geosite-dat", "geoip-dat"} {
		for _, raw := range [][]byte{{0xff}, protoBytes(1, protoBytes(1, []byte("empty"))), append(syntheticGeo(kind), syntheticGeo(kind)...)} {
			if _, err := geoDataEntries(ctx, raw, kind); err == nil {
				t.Fatal("malformed/empty/duplicate geodata accepted")
			}
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := geoDataEntries(canceled, syntheticGeo("geoip-dat"), "geoip-dat"); err == nil {
		t.Fatal("cancellation ignored")
	}
}
