//go:build linux

package configwriter

import (
	"context"
	"errors"

	"github.com/metacubex/mihomo/5gpn/configvalidator"
)

// ReverseWorker adapts the startup-bound authenticated reverse transport. It
// launches no process and grants no sandbox admission: service-manager lifetime
// and fixed-listener admission remain separate enablement requirements. All
// three byte strings, not just an operation hash, cross the worker boundary.
type ReverseWorker struct {
	transport       *configvalidator.ReverseValidator
	assetCatalog    string
	assetGeneration string
}

func (w *ReverseWorker) TrustedAssetPins() (string, string) {
	if w == nil {
		return "", ""
	}
	return w.assetCatalog, w.assetGeneration
}

// fullConfigCheckValidator is separate from ordinary mutation validation so a
// sequencing double cannot accidentally grant the stronger check receipt.
type fullConfigCheckValidator interface {
	ValidateConfig(context.Context, Binding, []byte, []byte) (Verdict, error)
}

var _ fullConfigCheckValidator = (*ReverseWorker)(nil)

type trustedAssetPinProvider interface {
	TrustedAssetPins() (catalog, generation string)
}

func NewReverseWorker(transport *configvalidator.ReverseValidator) (*ReverseWorker, error) {
	if transport == nil || transport.WorkerUID == 0 || transport.Dialect == "" || transport.Listener == nil {
		return nil, ErrValidatorUnavailable
	}
	return &ReverseWorker{transport: transport}, nil
}
func NewPinnedReverseWorker(transport *configvalidator.ReverseValidator, catalog, generation string) (*ReverseWorker, error) {
	if _, err := NewReverseWorker(transport); err != nil {
		return nil, err
	}
	if !validDigest256(catalog) || !validAssetGeneration(generation) {
		return nil, ErrValidatorUnavailable
	}
	return &ReverseWorker{transport: transport, assetCatalog: catalog, assetGeneration: generation}, nil
}
func (w *ReverseWorker) Validate(ctx context.Context, b Binding, old, next, operation []byte) (Verdict, error) {
	if w == nil || w.transport == nil || digest(old) != b.Baseline || digest(next) != b.Candidate || digest(operation) != b.Operation || b.Policy != Policy || b.AssetCatalog != w.assetCatalog || b.AssetGeneration != w.assetGeneration || !validDigest256(b.AssetCatalog) || !validAssetGeneration(b.AssetGeneration) {
		return Verdict{}, ErrInvalidVerdict
	}
	binding := configvalidator.Binding{Baseline: b.Baseline, Candidate: b.Candidate, Operation: b.Operation, Policy: b.Policy, Dialect: b.Dialect, AssetCatalog: w.assetCatalog, AssetGeneration: w.assetGeneration}
	v, e := w.transport.Validate(ctx, configvalidator.Request{Binding: binding, Baseline: old, Candidate: next, Operation: operation})
	if e != nil {
		return Verdict{}, e
	}
	if v.Binding != binding || !v.Approved || v.Scope != "full-pinned-dialect-v1" {
		return Verdict{}, errors.New("incomplete semantic verdict scope")
	}
	b.AssetCatalog = binding.AssetCatalog
	b.AssetGeneration = binding.AssetGeneration
	return Verdict{Binding: b, Approved: true}, nil
}

func (w *ReverseWorker) ValidateConfig(ctx context.Context, b Binding, candidate, operation []byte) (Verdict, error) {
	if b.Baseline != b.Candidate || digest(candidate) != b.Baseline || string(operation) != `{"Kind":"config.validate","Payload":{}}` {
		return Verdict{}, ErrInvalidVerdict
	}
	return w.Validate(ctx, b, candidate, candidate, operation)
}
