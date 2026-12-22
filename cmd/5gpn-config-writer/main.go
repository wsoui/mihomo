//go:build linux

// Fixed root activation entrypoint. It wires inert broker capabilities only;
// no runtime config parser, proxy constructors, process spawning or RPC paths.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/metacubex/mihomo/5gpn/configvalidator"
	"github.com/metacubex/mihomo/5gpn/configwriter"
)

// Set by the coordinated release build; never from argv/environment/RPC.
var dialect string
var coreSHA256 string
var assetCatalogDigest string
var assetGeneration string

func run(ctx context.Context) error {
	if len(os.Args) != 1 {
		return errors.New("arguments are not supported")
	}
	if !validDialect(dialect) {
		return errors.New("reviewed dialect is not pinned")
	}
	if !validCoreSHA256(coreSHA256) {
		return errors.New("reviewed runtime Core is not pinned")
	}
	if !validCoreSHA256(assetCatalogDigest) || !validAssetGeneration(assetGeneration) {
		return errors.New("reviewed worker assets are not pinned")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return errors.New("broker requires fixed root identity")
	}
	guard, e := newAccountGuard()
	if e != nil {
		return e
	}
	ids := guard.ids
	if e = guard.check(); e != nil {
		return e
	}
	reverse, cleanup, e := listenReverse(configvalidator.ReverseSocket, ids.worker.gid)
	if e != nil {
		return e
	}
	defer cleanup()
	worker, e := configwriter.NewPinnedReverseWorker(&configvalidator.ReverseValidator{Listener: reverse, WorkerUID: ids.worker.uid, Dialect: dialect}, assetCatalogDigest, assetGeneration)
	if e != nil {
		return e
	}
	identityValidator := &guardedValidator{worker: worker, guard: guard}
	backend, e := configwriter.NewBackendWithRelease(ids.broker.gid, identityValidator, dialect, guard.check, coreSHA256, assetCatalogDigest, assetGeneration)
	if e != nil {
		return e
	}
	broker, e := configwriter.ActivatedBroker(backend, ids.broker.uid, ids.broker.gid)
	if e != nil {
		return e
	}
	defer broker.Close()
	// Best-effort fixed-schema JSON lines go only to the standard service
	// journal stream. The bounded queue drops newest on overflow, counting loss;
	// neither a stalled journal nor shutdown may delay transaction authority.
	audit := configwriter.NewBrokerAudit(os.Stderr)
	defer audit.Close()
	if e = broker.SetAudit(audit); e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	monitorDone := make(chan struct{})
	go func() { defer close(monitorDone); guard.watch(ctx, cancel) }()
	defer func() { cancel(); <-monitorDone }()
	if e = notifyReady(); e != nil {
		return e
	}
	// Serve has a bounded queue and one ordered transaction worker. Admission
	// checks surround dispatch; the cancellation monitor also rejects observed
	// account changes while no request is active.
	return broker.Serve(ctx)
}

type guardedValidator struct {
	worker configwriter.Validator
	guard  *accountGuard
}

func (v *guardedValidator) TrustedAssetPins() (string, string) {
	if v == nil {
		return "", ""
	}
	if pins, ok := v.worker.(interface{ TrustedAssetPins() (string, string) }); ok {
		return pins.TrustedAssetPins()
	}
	return "", ""
}

type configCheckWorker interface {
	ValidateConfig(context.Context, configwriter.Binding, []byte, []byte) (configwriter.Verdict, error)
}

func (v *guardedValidator) Validate(ctx context.Context, b configwriter.Binding, old, next, op []byte) (configwriter.Verdict, error) {
	if e := v.guard.check(); e != nil {
		return configwriter.Verdict{}, e
	}
	pins, ok := v.worker.(interface{ TrustedAssetPins() (string, string) })
	if !ok || b.AssetCatalog == "" || b.AssetGeneration == "" {
		return configwriter.Verdict{}, configwriter.ErrInvalidVerdict
	}
	catalog, generation := pins.TrustedAssetPins()
	if b.AssetCatalog != catalog || b.AssetGeneration != generation {
		return configwriter.Verdict{}, configwriter.ErrInvalidVerdict
	}
	x, e := v.worker.Validate(ctx, b, old, next, op)
	if e != nil {
		return configwriter.Verdict{}, e
	}
	if e = v.guard.check(); e != nil {
		return configwriter.Verdict{}, e
	}
	if x.Binding != b {
		return configwriter.Verdict{}, configwriter.ErrInvalidVerdict
	}
	return x, nil
}

func (v *guardedValidator) ValidateConfig(ctx context.Context, b configwriter.Binding, candidate, op []byte) (configwriter.Verdict, error) {
	if v == nil || v.guard == nil {
		return configwriter.Verdict{}, configwriter.ErrValidatorUnavailable
	}
	worker, ok := v.worker.(configCheckWorker)
	if !ok {
		return configwriter.Verdict{}, configwriter.ErrValidatorUnavailable
	}
	if e := v.guard.check(); e != nil {
		return configwriter.Verdict{}, e
	}
	x, e := worker.ValidateConfig(ctx, b, candidate, op)
	if e != nil {
		return configwriter.Verdict{}, e
	}
	if e = v.guard.check(); e != nil {
		return configwriter.Verdict{}, e
	}
	if x.Binding != b {
		return configwriter.Verdict{}, configwriter.ErrInvalidVerdict
	}
	return x, nil
}
func validDialect(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func validCoreSHA256(s string) bool {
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
func validAssetGeneration(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	if e := run(ctx); e != nil && !errors.Is(e, context.Canceled) {
		fmt.Fprintln(os.Stderr, "5gpn-config-writer: startup or service admission failed")
		os.Exit(1)
	}
}
