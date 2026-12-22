//go:build !linux

package configwriter

import (
	"context"
	"errors"
	"testing"
)

func TestUnsupportedWriterFailsClosedWithoutPersistenceFallback(t *testing.T) {
	ctx := context.Background()
	if _, err := MutateViaBroker(ctx, "anything", Delete{Name: "node"}); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("mutate error=%v", err)
	}
	if _, err := ListNodesViaBroker(ctx); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("list error=%v", err)
	}
	if _, err := GetFallbackViaBroker(ctx); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("fallback error=%v", err)
	}
	if _, err := ReconcileViaBroker(ctx, "a", "b"); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("reconcile error=%v", err)
	}
	if _, err := PreviewImportViaBroker(ctx, "a", []byte("name: n")); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("preview error=%v", err)
	}
	if _, err := CheckConfigViaBroker(ctx, "a", "b", []byte("secret: synthetic")); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("check error=%v", err)
	}
}
