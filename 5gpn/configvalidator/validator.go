// Package configvalidator contains an incomplete, fail-closed validator prototype.
// It has no filesystem transaction or runtime config parser authority.
package configvalidator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const Policy = "5gpn-inert-ast-v1"
const MaxFrame = 8 << 20

type Binding struct {
	Baseline        string `json:"baseline"`
	Candidate       string `json:"candidate"`
	Operation       string `json:"operation"`
	Policy          string `json:"policy"`
	Dialect         string `json:"dialect"`
	AssetCatalog    string `json:"assetCatalog"`
	AssetGeneration string `json:"assetGeneration"`
}
type Verdict struct {
	Binding  Binding
	Approved bool
	Scope    string
}
type Request struct {
	Binding   Binding `json:"binding"`
	Baseline  []byte  `json:"baseline"`
	Candidate []byte  `json:"candidate"`
	Operation []byte  `json:"operation"`
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func Validate(ctx context.Context, r Request) (Verdict, error) {
	return validate(ctx, r, nil, nil)
}

// ValidateWithAssets accepts only a worker-preloaded immutable snapshot and
// independent release pins. It exercises exact-transaction asset evidence but
// deliberately cannot issue a semantic Verdict while other gates are missing.
func ValidateWithAssets(ctx context.Context, r Request, snapshot *AssetSnapshot, expected CatalogExpectation) (Verdict, error) {
	if snapshot == nil || r.Binding.AssetCatalog == "" || r.Binding.AssetGeneration == "" || r.Binding.AssetCatalog != expected.Digest || r.Binding.AssetGeneration != expected.Generation {
		return Verdict{}, errors.New("trusted asset handoff mismatch")
	}
	return validate(ctx, r, snapshot, &expected)
}

func validate(ctx context.Context, r Request, assets *AssetSnapshot, expected *CatalogExpectation) (Verdict, error) {
	if err := ctx.Err(); err != nil {
		return Verdict{}, err
	}
	if r.Binding.Policy != Policy || r.Binding.Dialect == "" {
		return Verdict{}, errors.New("unsupported validator policy")
	}
	if digest(r.Baseline) != r.Binding.Baseline || digest(r.Candidate) != r.Binding.Candidate || digest(r.Operation) != r.Binding.Operation {
		return Verdict{}, errors.New("binding hash mismatch")
	}
	if err := checkTree(r.Baseline); err != nil {
		return Verdict{}, fmt.Errorf("baseline: %w", err)
	}
	if err := checkTree(r.Candidate); err != nil {
		return Verdict{}, fmt.Errorf("candidate: %w", err)
	}
	var coverage membershipCoverage
	// Proof stages are pure and independent of the root planner. Passing these
	// checks is necessary but not a semantic approval: protocol option schemas,
	// cryptographic format correctness, rule asset availability and provider
	// catalogs still require independently complete validation.
	if assets != nil {
		if expected == nil {
			return Verdict{}, errors.New("trusted asset handoff unavailable")
		}
		proof, err := VerifyAssetEvidence(ctx, r, assets, *expected)
		if err != nil {
			return Verdict{}, err
		}
		if err = proof.checkTransactionCoverage(ctx, r, *expected, &coverage); err != nil {
			return Verdict{}, err
		}
	} else {
		changed, err := checkBoundOperation(ctx, r)
		if err != nil {
			return Verdict{}, err
		}
		if err := checkChangedOptions(ctx, changed); err != nil {
			return Verdict{}, err
		}
		if err := checkReferencesCoverage(ctx, r.Candidate, nil, &coverage); err != nil {
			return Verdict{}, err
		}
	}

	return Verdict{}, semanticApprovalUnavailable(coverage)
}

// Even fully supported names-only membership cannot certify protocol, runtime,
// provider refresh or complete config semantics. Keep this as an unconditional
// denial and explicitly preserve unknown membership coverage at this boundary.
func semanticApprovalUnavailable(coverage membershipCoverage) error {
	if coverage.checked != coverage.supported+coverage.unknown || coverage.unknown != 0 {
		return errors.New("semantic schema/reference validation not implemented; group membership coverage incomplete; no approval issued")
	}
	return errors.New("semantic schema/reference validation not implemented; no approval issued")
}
func checkTree(b []byte) error {
	_, err := parse(b, MaxConfigBytes)
	return err
}
func Marshal(r Request) ([]byte, error) { return json.Marshal(r) }
