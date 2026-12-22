//go:build linux

package configwriter

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/5gpn/configvalidator"
)

func TestPinnedReverseWorkerRejectsStaleReleaseBeforeTransport(t *testing.T) {
	catalog := strings.Repeat("a", 64)
	// The deliberately unopened listener must never be used for mismatched pins.
	transport := &configvalidator.ReverseValidator{Listener: new(net.UnixListener), WorkerUID: 992, Dialect: "test-release"}
	worker, err := NewPinnedReverseWorker(transport, catalog, "generation-1")
	if err != nil {
		t.Fatal(err)
	}
	old, next, operation := []byte("old"), []byte("new"), []byte("operation")
	base := Binding{Baseline: digest(old), Candidate: digest(next), Operation: digest(operation), Policy: Policy, Dialect: "test-release", AssetCatalog: catalog, AssetGeneration: "generation-1"}
	for _, field := range []string{"catalog", "generation"} {
		binding := base
		if field == "catalog" {
			binding.AssetCatalog = strings.Repeat("b", 64)
		} else {
			binding.AssetGeneration = "generation-2"
		}
		if _, err := worker.Validate(context.Background(), binding, old, next, operation); !errors.Is(err, ErrInvalidVerdict) {
			t.Fatalf("%s mismatch accepted: %v", field, err)
		}
	}
	if gotCatalog, gotGeneration := worker.TrustedAssetPins(); gotCatalog != catalog || gotGeneration != "generation-1" {
		t.Fatal("request changed startup pins")
	}
	if _, err := NewPinnedReverseWorker(transport, "", "generation-1"); !errors.Is(err, ErrValidatorUnavailable) {
		t.Fatal("missing catalog admitted")
	}
}

func TestMissingBackendAssetPinsRejectMutationAndPreview(t *testing.T) {
	backend, _ := diskBackend(t)
	backend.assetCatalog, backend.assetGeneration = "", ""
	before, err := backend.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := diskMutate(backend)
	if !errors.Is(err, ErrValidatorUnavailable) || result.Save != NotSaved {
		t.Fatalf("missing pins mutation: %+v %v", result, err)
	}
	if _, err := backend.previewImport(context.Background(), digest(before), []byte("[]")); err == nil {
		t.Fatal("missing pins preview admitted")
	}
	after, err := backend.Read(context.Background())
	if err != nil || string(before) != string(after) {
		t.Fatal("rejected request changed config")
	}
}
