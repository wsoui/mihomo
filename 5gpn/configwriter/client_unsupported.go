//go:build !linux

package configwriter

import (
	"context"
	"errors"
)

// Unsupported platforms expose the same API shape to keep management builds
// portable, but fail closed before any path open, parser, constructor, retry,
// or alternate persistence implementation. Managed callers must surface this
// as unavailable; they must never fall back to nodes.Store or os writes.
var ErrWriterUnavailable = errors.New("managed configuration writer unavailable on this platform")

const BrokerSocket = ""

func MutateViaBroker(context.Context, string, Operation) (Result, error) {
	return Result{Save: NotSaved, Runtime: RuntimeNotAttempted}, ErrWriterUnavailable
}
func ListNodesViaBroker(context.Context) (NodesView, error) { return NodesView{}, ErrWriterUnavailable }
func GetFallbackViaBroker(context.Context) (FallbackView, error) {
	return FallbackView{}, ErrWriterUnavailable
}
func ReconcileViaBroker(context.Context, string, string) (Reconciliation, error) {
	return Reconciliation{}, ErrWriterUnavailable
}
func PreviewImportViaBroker(context.Context, string, []byte) (ImportPreview, error) {
	return ImportPreview{}, ErrWriterUnavailable
}
func CheckConfigViaBroker(context.Context, string, string, []byte) (ConfigCheck, error) {
	return ConfigCheck{}, ErrWriterUnavailable
}

// Keep errors.Is usable by callers that classify unavailable broker failures.
var _ = errors.Is
