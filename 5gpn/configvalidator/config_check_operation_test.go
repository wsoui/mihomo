package configvalidator

import (
	"context"
	"strings"
	"testing"
)

func fullCheckOperationRequest(baseline, candidate, operation string) Request {
	r := Request{Baseline: []byte(baseline), Candidate: []byte(candidate), Operation: []byte(operation)}
	r.Binding = Binding{Baseline: digest(r.Baseline), Candidate: digest(r.Candidate), Operation: digest(r.Operation), Policy: Policy, Dialect: "test-build"}
	return r
}

func TestConfigValidateOperationIsExactReadOnlyAndChecksAllNodes(t *testing.T) {
	const op = `{"Kind":"config.validate","Payload":{}}`
	r := fullCheckOperationRequest(semanticFixture, semanticFixture, op)
	nodes, err := checkBoundOperation(context.Background(), r)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("no-op admission: nodes=%d error=%v", len(nodes), err)
	}
	// No changed-node shortcut: existing unsupported virtual-network credentials
	// still go through the option gate, rather than acquiring baseline authority.
	if err := checkChangedOptions(context.Background(), nodes); err == nil {
		t.Fatal("unsupported existing node bypassed option gate")
	}
	if v, err := Validate(context.Background(), r); err == nil || v.Approved {
		t.Fatal("operation admission granted semantic approval")
	}
	for _, baseline := range []string{"{}\n", "proxies: []\n"} {
		r := fullCheckOperationRequest(baseline, baseline, op)
		if _, err := checkBoundOperation(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if v, err := Validate(context.Background(), r); err == nil || v.Approved {
			t.Fatal("minimal no-op granted semantic approval")
		}
	}
}

func TestConfigValidateOperationRejectsAlternatePayloadAndAnyByteChange(t *testing.T) {
	const op = `{"Kind":"config.validate","Payload":{}}`
	for _, malformed := range []string{
		`{"Kind":"config.validate","Payload":{"Name":"alpha"}}`,
		`{"Kind":"config.validate","Payload":{"Name":""}}`,
		`{"Kind":"config.validate","Payload":{"Nodes":""}}`,
		`{"Kind":"config.validate","Payload":{"Group":""}}`,
		`{"Kind":"config.validate","Payload":null}`,
		`{"Kind":"config.validate"}`,
		`{"Kind":"config.validate","Payload":{},"extra":0}`,
		`{"Kind":"config.validate","Kind":"config.validate","Payload":{}}`,
		`{"kind":"config.validate","Payload":{}}`,
		`{"Kind":"config.validate","Payload":{}} `,
	} {
		r := fullCheckOperationRequest(semanticFixture, semanticFixture, malformed)
		if _, err := checkBoundOperation(context.Background(), r); err == nil {
			t.Fatalf("alternate operation admitted: %s", malformed)
		}
	}
	for _, candidate := range []string{semanticFixture + "\n", strings.Replace(semanticFixture, "synthetic-protected", "changed", 1)} {
		r := fullCheckOperationRequest(semanticFixture, candidate, op)
		if _, err := checkBoundOperation(context.Background(), r); err == nil {
			t.Fatal("non-identical snapshot admitted")
		}
	}
	for _, baseline := range []string{"proxies: {}\n", "proxies: [" + strings.Repeat("{},", MaxStaticNodes) + "{}]\n"} {
		r := fullCheckOperationRequest(baseline, baseline, op)
		if _, err := checkBoundOperation(context.Background(), r); err == nil {
			t.Fatal("invalid static node container admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := fullCheckOperationRequest(semanticFixture, semanticFixture, op)
	if _, err := checkBoundOperation(ctx, r); err == nil {
		t.Fatal("cancelled check admitted")
	}
}

func TestConfigValidateOperationUsesPinnedAssetsWithoutApproval(t *testing.T) {
	ctx := context.Background()
	base, manifest, blobs, expected := assetFixture(t)
	r := fullCheckOperationRequest(string(base.Baseline), string(base.Baseline), `{"Kind":"config.validate","Payload":{}}`)
	r.Binding.AssetCatalog = expected.Digest
	r.Binding.AssetGeneration = expected.Generation
	snapshot := loadAssets(t, manifest, blobs)
	proof, err := VerifyAssetEvidence(ctx, r, snapshot, expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := proof.CheckTransaction(ctx, r, expected); err != nil {
		t.Fatal(err)
	}
	if v, err := ValidateWithAssets(ctx, r, snapshot, expected); err == nil || v.Approved {
		t.Fatal("staged whole-config checks enabled production semantic approval")
	}
	bad := r
	bad.Candidate = append([]byte("# byte change\n"), r.Candidate...)
	bad.Binding.Candidate = digest(bad.Candidate)
	if _, err := checkBoundOperationAssets(ctx, bad, proof); err == nil {
		t.Fatal("reused asset proof admitted changed snapshot")
	}
	if _, err := VerifyAssetEvidence(ctx, r, snapshot, CatalogExpectation{Digest: expected.Digest, Generation: "rotated"}); err == nil {
		t.Fatal("whole-config check accepted stale generation")
	}
}
