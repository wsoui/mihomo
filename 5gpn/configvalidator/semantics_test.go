package configvalidator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const semanticFixture = `secret: synthetic-protected
proxy-providers: {p: {type: file, path: /never-read}}
proxies:
 - {name: alpha, type: http, server: example.invalid, port: 443, password: synthetic, opaque: {keep: [true, null]}}
 - {name: legacy, type: wireguard, private-key: synthetic-never-parse}
proxy-groups:
 - {name: Proxies, type: select, proxies: [alpha, legacy], use: [p]}
rules: ['MATCH,alpha,no-resolve']
`

func semanticRequest(t *testing.T, baseline, candidate string, op operationEnvelope) Request {
	t.Helper()
	raw, e := json.Marshal(op)
	if e != nil {
		t.Fatal(e)
	}
	r := Request{Baseline: []byte(baseline), Candidate: []byte(candidate), Operation: raw}
	r.Binding = Binding{Baseline: digest(r.Baseline), Candidate: digest(r.Candidate), Operation: digest(raw), Policy: Policy, Dialect: "test-build"}
	return r
}
func TestIndependentBoundOperationCorpus(t *testing.T) {
	for _, kind := range []string{"nodes.import", "nodes.update", "nodes.delete", "fallback.set"} {
		t.Run(kind, func(t *testing.T) {
			op := operationEnvelope{Kind: kind}
			next := semanticFixture
			switch kind {
			case "nodes.import":
				op.Payload.Nodes = []byte("proxies: [{name: gamma, type: socks5, server: example.invalid, port: 1080, opaque: {a: null}}]\n")
				next = strings.Replace(next, "proxy-groups:", " - {name: gamma, type: socks5, server: example.invalid, port: 1080, opaque: {a: null}}\nproxy-groups:", 1)
				next = strings.Replace(next, "proxies: [alpha, legacy]", "proxies: [alpha, legacy, gamma]", 1)
			case "nodes.update":
				op.Payload.Name = "alpha"
				op.Payload.Node = []byte("name: alpha\ntype: http\nserver: changed.invalid\nport: 8443\nopaque: {preserved: [false, null]}\n")
				next = strings.Replace(next, "{name: alpha, type: http, server: example.invalid, port: 443, password: synthetic, opaque: {keep: [true, null]}}", "{name: alpha, type: http, server: changed.invalid, port: 8443, opaque: {preserved: [false, null]}}", 1)
			case "nodes.delete":
				op.Payload.Name = "alpha"
				next = strings.Replace(next, " - {name: alpha, type: http, server: example.invalid, port: 443, password: synthetic, opaque: {keep: [true, null]}}\n", "", 1)
				next = strings.Replace(next, "[alpha, legacy]", "[legacy]", 1)
				next = strings.Replace(next, "MATCH,alpha", "MATCH,legacy", 1)
				// Delete must not make a protected rule edit. Use a baseline with legacy
				// fallback so this is an actual isolated deletion.
			case "fallback.set":
				op.Payload.Group = "legacy"
				next = strings.Replace(next, "MATCH,alpha", "MATCH,legacy", 1)
			}
			baseline := semanticFixture
			if kind == "nodes.delete" {
				baseline = strings.Replace(baseline, "MATCH,alpha", "MATCH,legacy", 1)
			}
			r := semanticRequest(t, baseline, next, op)
			if _, e := checkBoundOperation(context.Background(), r); e != nil {
				t.Fatal(e)
			}
			if e := checkReferences(context.Background(), r.Candidate); e != nil {
				t.Fatal(e)
			}
			if v, e := Validate(context.Background(), r); e == nil || v.Approved {
				t.Fatal("partial schema checks enabled approval")
			}
			bad := r
			bad.Candidate = []byte(strings.Replace(next, "synthetic-protected", "tampered", 1))
			bad.Binding.Candidate = digest(bad.Candidate)
			if _, e := checkBoundOperation(context.Background(), bad); e == nil {
				t.Fatal("protected edit accepted")
			}
		})
	}
}
func TestIndependentOperationRejectsMalformedAndMixedPayload(t *testing.T) {
	for _, op := range []string{
		`{"Kind":"fallback.set","Payload":{"Group":"DIRECT"}}`,
		`{"Kind":"fallback.set","Payload":{"Group":"legacy","Name":"alpha"}}`,
		`{"Kind":"fallback.set","Payload":{"Group":"legacy"},"Kind":"nodes.delete"}`,
		`{"kind":"fallback.set","Payload":{"Group":"legacy"}}`,
		`{"Kind":"fallback.set","Payload":{"Group":"provider-only"}}`,
		`{"Kind":"nodes.update","Payload":{"Name":"alpha","Node":"bmFtZTogYWxwaGEKdHlwZTogd2lyZWd1YXJkCg=="}}`,
	} {
		r := Request{Baseline: []byte(semanticFixture), Candidate: []byte(semanticFixture), Operation: []byte(op)}
		if _, e := checkBoundOperation(context.Background(), r); e == nil {
			t.Fatal("invalid operation accepted", op)
		}
	}
}
func TestIndependentReferenceCompatibilityCorpus(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"missing-member", "proxies: [alpha, legacy]", "proxies: [missing, legacy]"},
		{"group-cycle", "proxies: [alpha, legacy]", "proxies: [Proxies]"},
		{"dialer-missing", "server: example.invalid", "dialer-proxy: missing, server: example.invalid"},
		{"dialer-group-cycle", "server: example.invalid", "dialer-proxy: Proxies, server: example.invalid"},
		{"missing-provider", "use: [p]", "use: [missing]"},
		{"group-empty-fallback", "type: select", "type: select, empty-fallback: Proxies"},
		{"missing-rule-target", "MATCH,alpha", "MATCH,missing"},
		{"removed-group-type", "type: select", "type: relay"},
		{"duplicate-name", "name: legacy", "name: alpha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(semanticFixture, tc.old, tc.next, 1)
			if e := checkReferences(context.Background(), []byte(raw)); e == nil {
				t.Fatal("invalid reference accepted")
			}
		})
	}
	for _, extra := range []string{
		"rule-providers: {rp: {type: file, behavior: domain, path: /never-read}}\nsub-rules: {s: ['RULE-SET,rp,legacy']}\n",
		"sub-rules: {s: ['MATCH,legacy']}\n",
	} {
		raw := strings.Replace(semanticFixture, "MATCH,alpha,no-resolve", "SUB-RULE,(NETWORK,TCP),s", 1) + extra
		if e := checkReferences(context.Background(), []byte(raw)); e != nil {
			t.Fatal(e)
		}
	}
	for _, extra := range []string{
		"sub-rules: {s: ['SUB-RULE,(NETWORK,TCP),s']}\n",
		"sub-rules: {s: ['RULE-SET,missing,legacy']}\n",
	} {
		raw := strings.Replace(semanticFixture, "MATCH,alpha,no-resolve", "SUB-RULE,(NETWORK,TCP),s", 1) + extra
		if e := checkReferences(context.Background(), []byte(raw)); e == nil {
			t.Fatal("bad subrule graph accepted")
		}
	}
}
func TestIndependentBindingEachByteFamily(t *testing.T) {
	op := operationEnvelope{Kind: "fallback.set"}
	op.Payload.Group = "legacy"
	original := semanticRequest(t, semanticFixture, strings.Replace(semanticFixture, "MATCH,alpha", "MATCH,legacy", 1), op)
	for _, which := range []string{"baseline", "candidate", "operation", "policy", "dialect"} {
		r := original
		switch which {
		case "baseline":
			r.Baseline = append(append([]byte{}, r.Baseline...), ' ')
		case "candidate":
			r.Candidate = append(append([]byte{}, r.Candidate...), ' ')
		case "operation":
			r.Operation = append(append([]byte{}, r.Operation...), ' ')
		case "policy":
			r.Binding.Policy = "bad"
		case "dialect":
			r.Binding.Dialect = ""
		}
		if v, e := Validate(context.Background(), r); e == nil || v.Approved {
			t.Fatal("bad binding approved", which)
		}
	}
}
