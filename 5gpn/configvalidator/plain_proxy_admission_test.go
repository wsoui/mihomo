package configvalidator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	"gopkg.in/yaml.v3"
)

// Source-only fence, never an import/execution of the runtime constructor graph.
// Complete ParseProxy also fences its post-constructor mux handling; the DNS
// enum, name map and defaulting conversion are all included in the exact key set.
func TestPlainProxyAdmissionSourceParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/plain_proxy_admission_source.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshots map[string]map[string]string
	if err := json.Unmarshal(raw, &snapshots); err != nil {
		t.Fatal(err)
	}
	expectedKeys := map[string][]string{
		"adapter/adapter.go":              {"NewProxy"},
		"adapter/outbound/base.go":        {"*Base.DialOptions", "*BasicOption.NewDialer", "*BasicOption.NewTunnel", "NewAutoCloseProxyAdapter", "NewBase"},
		"adapter/outbound/http.go":        {"NewHttp"},
		"adapter/outbound/socks5.go":      {"NewSocks5"},
		"adapter/parser.go":               {"ParseProxy", "applyProxyOptions"},
		"common/utils/uuid.go":            {"NewUUIDV4"},
		"component/dialer/dialer.go":      {"NewDialer"},
		"component/dialer/options.go":     {"WithInterface", "WithMPTCP", "WithOnlySingleStack", "WithPreferIPv4", "WithPreferIPv6", "WithRoutingMark", "WithTFO", "applyOptions"},
		"component/proxydialer/byname.go": {"NewByName"},
		"constant/dns.go":                 {"DNSPrefer.String", "*DNSPrefer.UnmarshalText", "DNSPrefer constants", "dnsPreferMap"},
	}
	if len(snapshots) != len(expectedKeys) {
		t.Fatal("incomplete constructor/helper source file fence")
	}
	for path, keys := range expectedKeys {
		got, exists := snapshots[path]
		if !exists || len(got) != len(keys) {
			t.Fatalf("incomplete plain-proxy source keys for %s", path)
		}
		for _, key := range keys {
			if _, ok := got[key]; !ok {
				t.Fatalf("plain-proxy source key missing: %s:%s", path, key)
			}
		}
	}
	for path, expected := range snapshots {
		source, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		functions := expected
		if path == "constant/dns.go" {
			functions = map[string]string{}
			for key, value := range expected {
				if key != "DNSPrefer constants" && key != "dnsPreferMap" {
					functions[key] = value
				}
			}
		}
		if !reflect.DeepEqual(functions, normalizedRuleSource(t, source, functions)) {
			t.Errorf("plain proxy constructor/helper drift in %s; review profile and fixtures", path)
		}
		if path == "constant/dns.go" {
			want := map[string]string{"DNSPrefer constants": expected["DNSPrefer constants"], "dnsPreferMap": expected["dnsPreferMap"]}
			if !reflect.DeepEqual(want, normalizedDNSDeclarations(t, source)) {
				t.Errorf("DNS preference enum/map source drift in %s", path)
			}
		}
	}
	dnsSource, err := os.ReadFile("../../constant/dns.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]string{"*DNSPrefer.UnmarshalText": snapshots["constant/dns.go"]["*DNSPrefer.UnmarshalText"]}
	changedLookup := bytes.Replace(dnsSource, []byte("p = DualStack"), []byte("p = IPv6Only"), 1)
	if bytes.Equal(dnsSource, changedLookup) || reflect.DeepEqual(funcs, normalizedRuleSource(t, changedLookup, funcs)) {
		t.Fatal("DNS preference lookup drift negative control failed")
	}
	changedMap := bytes.Replace(dnsSource, []byte("DualStack.String():  DualStack"), []byte("DualStack.String():  IPv4Only"), 1)
	wantDecls := map[string]string{"DNSPrefer constants": snapshots["constant/dns.go"]["DNSPrefer constants"], "dnsPreferMap": snapshots["constant/dns.go"]["dnsPreferMap"]}
	if bytes.Equal(dnsSource, changedMap) || reflect.DeepEqual(wantDecls, normalizedDNSDeclarations(t, changedMap)) {
		t.Fatal("DNS preference enum/map drift negative control failed")
	}
	for _, path := range []string{"adapter/outbound/http.go", "adapter/outbound/socks5.go"} {
		source, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		changed := bytes.Replace(source, []byte("if option.TLS {"), []byte("if !option.TLS {"), 1)
		if bytes.Equal(source, changed) || reflect.DeepEqual(snapshots[path], normalizedRuleSource(t, changed, snapshots[path])) {
			t.Fatal("constructor branch drift negative control failed")
		}
	}
}

func normalizedDNSDeclarations(t *testing.T, source []byte) map[string]string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), "dns.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, decl := range parsed.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			match := false
			key := ""
			switch x := spec.(type) {
			case *ast.ValueSpec:
				if len(x.Names) > 0 && x.Names[0].Name == "DualStack" {
					match = true
					key = "DNSPrefer constants"
				}
				if len(x.Names) > 0 && x.Names[0].Name == "dnsPreferMap" {
					match = true
					key = "dnsPreferMap"
				}
			}
			if match {
				var b bytes.Buffer
				if err := format.Node(&b, token.NewFileSet(), gen); err != nil {
					t.Fatal(err)
				}
				found[key] = b.String()
			}
		}
	}
	return found
}

func plainFixture(t *testing.T, typ, patch string, omit string) *yaml.Node {
	t.Helper()
	n := optionNode(t, "{name: plain, type: "+typ+", server: example.invalid, port: 1080}")
	p := optionNode(t, "{"+patch+"}")
	for i := 0; i < len(p.Content); i += 2 {
		if old := field(n, p.Content[i].Value); old != nil {
			*old = *p.Content[i+1]
		} else {
			n.Content = append(n.Content, p.Content[i], p.Content[i+1])
		}
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == omit {
			n.Content = append(n.Content[:i], n.Content[i+2:]...)
			break
		}
	}
	return n
}

func TestPlainProxyAdmissionCancellationAndNoApproval(t *testing.T) {
	for _, typ := range []string{"http", "socks5"} {
		n := plainFixture(t, typ, "headers: {X-Synthetic: first, X-Other: second}, password: synthetic-secret-sentinel", "")
		out, mapping, err := decodeOptions(n)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if ok, err := checkPlainProxyAdmission(ctx, out, mapping); ok || !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled profile: %v %v", ok, err)
		}
		ctx, cancel = context.WithCancel(context.Background())
		// Cancellation at the post-decode guard, rather than only at entry.
		ctx = &plainProfileCancelContext{Context: ctx, cancel: cancel}
		if ok, err := checkPlainProxyAdmission(ctx, out, mapping); ok || !errors.Is(err, context.Canceled) {
			t.Fatalf("post-decode profile cancellation: %v %v", ok, err)
		}
		cancel()
		if ok, err := checkPlainProxyAdmission(context.Background(), out, mapping); !ok || err != nil {
			t.Fatalf("plain headers/profile: %v %v", ok, err)
		}
		raw := "proxies: [{name: plain, type: " + typ + ", server: example.invalid, port: 80, password: synthetic-secret-sentinel}]\nproxy-groups: [{name: g, type: select, proxies: [plain]}]\nrules: ['MATCH,plain']\n"
		r := semanticRequest(t, raw, raw, operationEnvelope{Kind: "config.validate"})
		if v, err := Validate(context.Background(), r); v.Approved || err == nil || strings.Contains(err.Error(), "sentinel") {
			t.Fatal("plain constructor profile approved or leaked input")
		}
	}
}

type plainProfileCancelContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *plainProfileCancelContext) Err() error {
	c.checks++
	if c.checks == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestPlainProxyAdmissionWeakFixtureMatrix(t *testing.T) {
	for _, typ := range []string{"http", "socks5"} {
		for _, tc := range []struct {
			name, patch, omit string
			decode, profile   bool
		}{
			{"defaults", "", "", true, true}, {"zero", "port: 0, server: ''", "", true, true}, {"negative", "port: -1", "", true, true}, {"oversized", "port: 65536", "", true, true}, {"weak-port", "port: '0x20'", "", true, true}, {"float-port", "port: 80.9", "", true, true}, {"null-required", "name: null, server: null, port: null", "", true, true}, {"missing-type", "", "type", false, false}, {"malformed-type", "type: 123", "", false, false}, {"missing-name", "", "name", false, false}, {"missing-server", "", "server", false, false}, {"missing-port", "", "port", false, false}, {"bad-port", "port: secret-port-sentinel", "", false, false}, {"bad-credentials", "password: [secret-password-sentinel]", "", false, false}, {"quoted-bool", "tls: 'false'", "", false, false}, {"numeric-bools", "tls: 0, udp: 1, tfo: 1, mptcp: 0", "", true, true}, {"null-tls", "tls: null", "", true, true}, {"ignored-verifier-bool-malformed", "tls: false, skip-cert-verify: 'false'", "", false, false}, {"weak-ignored-credentials", "tls: false, certificate: 123, private_key: 456, fingerprint: 789", "", true, true}, {"weak-auth", "username: 123, password: 456", "", true, true}, {"ignored-security", "tls: false, fingerprint: invalid-pin-sentinel, certificate: /never-open/cert, private-key: /never-open/key, name-cert-verify: '[', sni: '['", "", true, true}, {"ignored-malformed-pair", "tls: false, certificate: malformed-secret-sentinel, private-key: ''", "", true, true}, {"ignored-still-decoded", "tls: false, certificate: [secret-certificate-sentinel]", "", false, false}, {"basic", "ip-version: unknown-default, interface-name: nonexistent, routing-mark: -1, dialer-proxy: unresolved", "", true, true}, {"opaque", "opaque: {certificate: [secret-opaque-sentinel], enabled: [true, null]}, smux: [opaque]", "", true, true}, {"disabled-mux", "smux: {enabled: false, protocol: arbitrary}", "", true, true}, {"malformed-disabled-mux", "smux: {enabled: false, max-streams: secret-mux-sentinel}", "", false, false}, {"enabled-mux-outside", "smux: {enabled: true, protocol: smux}", "", true, false}, {"tls-outside", "tls: true", "", true, false}, {"disabled-h2mux-policy", "smux: {enabled: false, protocol: h2mux}", "", false, false},
		} {
			t.Run(typ+"/"+tc.name, func(t *testing.T) {
				n := plainFixture(t, typ, tc.patch, tc.omit)
				before, err := encode(n)
				if err != nil {
					t.Fatal(err)
				}
				out, mapping, err := decodeOptions(n)
				if (err == nil) != tc.decode {
					t.Fatalf("decode acceptance=%v, want %v", err == nil, tc.decode)
				}
				if err != nil {
					if strings.Contains(err.Error(), "sentinel") {
						t.Fatal("decoder leaked credential/input")
					}
					return
				}
				ref := optionSchema(typ)
				d := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
				if err := d.Decode(mapping, ref); err != nil || !reflect.DeepEqual(out, ref) {
					t.Fatal("shared weak decode parity failed")
				}
				ok, err := checkPlainProxyAdmission(context.Background(), out, mapping)
				if err != nil || ok != tc.profile {
					t.Fatalf("profile=%v err=%v", ok, err)
				}
				if ok && checkChangedOptions(context.Background(), []*yaml.Node{n}) != nil {
					t.Fatal("profile rejected by integrated option gate")
				}
				after, err := encode(n)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("profile modified opaque/credential syntax")
				}
			})
		}
	}
}
