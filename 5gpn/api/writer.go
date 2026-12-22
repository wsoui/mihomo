package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/5gpn/configwriter"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/hub/route"
)

// These package-private seams exercise handlers without granting callers an
// endpoint/path choice. Production always uses the fixed authenticated client.
var writerMutate = configwriter.MutateViaBroker
var writerList = configwriter.ListNodesViaBroker
var writerFallback = configwriter.GetFallbackViaBroker
var writerPreview = configwriter.PreviewImportViaBroker
var writerApply = func(ctx context.Context, request SavedRuntimeApplyRequest) error {
	return ApplySavedRuntime(ctx, request)
}
var runtimeApplyMu sync.Mutex

// SavedRuntimeApplyRequest is the only input to the managed runtime-apply
// boundary. Callers supply the broker's full saved SHA-256; they cannot choose
// a path or provide bytes. The runtime reads the fixed process configuration.
type SavedRuntimeApplyRequest struct {
	ExpectedRevision string `json:"expected_revision"`
}

var (
	ErrRuntimeRevision  = errors.New("invalid saved runtime revision")
	ErrRuntimeIdentity  = errors.New("runtime apply requires a non-root service identity")
	ErrRuntimeUncertain = errors.New("runtime apply outcome is uncertain")
)

// ApplySavedRuntime applies exactly the broker-confirmed fixed config revision.
// It is exported for the managed companion integration; HTTP handlers use the
// same function through writerApply. No caller-selected path/content exists.
func ApplySavedRuntime(ctx context.Context, request SavedRuntimeApplyRequest) error {
	return applySavedRuntimeWith(ctx, request, runtimeIdentityIsRoot, readRuntimeConfig,
		executor.ParseWithBytes, route.ApplySavedManagedConfigAndVerify, &runtimeApplyMu)
}

// applySavedConfig remains a narrow handler seam while the public typed API is
// adopted by companion callers.
func applySavedConfig(ctx context.Context, revision string) error {
	return ApplySavedRuntime(ctx, SavedRuntimeApplyRequest{ExpectedRevision: revision})
}

// applySavedRuntimeWith contains the revision-fence protocol with injectable
// parser/apply/read seams for sequencing tests. The production wrapper supplies
// the fixed config reader and mihomo runtime APIs above.
func applySavedRuntimeWith(ctx context.Context, request SavedRuntimeApplyRequest, identityIsRoot func() bool, read func() ([]byte, error), parse func([]byte) (*config.Config, error), applyAndVerify func(*config.Config, func() error) error, serial *sync.Mutex) error {
	if !validFullRevision(request.ExpectedRevision) {
		return ErrRuntimeRevision
	}
	if identityIsRoot() {
		return ErrRuntimeIdentity
	}
	if serial == nil {
		return errors.New("runtime apply serialization is unavailable")
	}
	serial.Lock()
	defer serial.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := read()
	if err != nil {
		return errors.New("runtime config unavailable")
	}
	if err := verifySavedBytes(raw, request.ExpectedRevision); err != nil {
		return err
	}
	beforeApply, err := read()
	if err != nil {
		return errors.New("runtime config unavailable before apply")
	}
	if err := verifySavedBytes(beforeApply, request.ExpectedRevision); err != nil {
		return errors.New("saved revision changed before runtime apply")
	}
	if !bytes.Equal(raw, beforeApply) {
		return errors.New("saved bytes changed before runtime apply")
	}
	cfg, err := parse(raw)
	if err != nil {
		return errors.New("saved config could not be parsed by the runtime")
	}
	// Parsing may take time. Fence again immediately before apply so a disk
	// change during parsing cannot be mislabeled as this saved generation.
	beforeApply, err = read()
	if err != nil {
		return errors.New("runtime config unavailable immediately before apply")
	}
	if err := verifySavedBytes(beforeApply, request.ExpectedRevision); err != nil {
		return errors.New("saved revision changed immediately before runtime apply")
	}
	if !bytes.Equal(raw, beforeApply) {
		return errors.New("saved bytes changed immediately before runtime apply")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The API mutex only serializes saved requests. The route owns the fence
	// shared with legacy PUT, PATCH and startup/SIGHUP, and must retain it through
	// this bounded final observation. Calling a separately locking apply and
	// reading afterward would allow another runtime generation into the receipt.
	verified := false
	var verificationErr error
	verify := func() error {
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrRuntimeUncertain, err)
		}
		afterApply, err := read()
		if err != nil {
			return errors.Join(ErrRuntimeUncertain, errors.New("runtime config unavailable after apply"))
		}
		if err := verifySavedBytes(afterApply, request.ExpectedRevision); err != nil {
			return errors.Join(ErrRuntimeUncertain, errors.New("disk revision changed during runtime apply"))
		}
		if !bytes.Equal(raw, afterApply) {
			return errors.Join(ErrRuntimeUncertain, errors.New("saved bytes changed during runtime apply"))
		}
		return nil
	}
	err = applyAndVerify(cfg, func() error {
		verificationErr = verify()
		verified = verificationErr == nil
		return verificationErr
	})
	if verificationErr != nil {
		return verificationErr
	}
	if err != nil || !verified {
		return errors.Join(ErrRuntimeUncertain, errors.New("runtime apply failed or was not verified"))
	}
	return nil
}

func verifySavedBytes(raw []byte, expected string) error {
	current, _ := configwriter.Revisions(raw)
	if current != expected {
		return errors.New("saved revision does not match broker receipt")
	}
	return nil
}

func validFullRevision(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

const managedRuntimeConfig = "/etc/5gpn/mihomo/config.yaml"

func runtimeIdentityIsRoot() bool { return runtimeUIDsAreRoot(os.Getuid(), os.Geteuid()) }

func runtimeUIDsAreRoot(real, effective int) bool { return real == 0 || effective == 0 }

func readRuntimeConfig() ([]byte, error) {
	f, err := os.Open(managedRuntimeConfig)
	if err != nil {
		return nil, errors.New("runtime config unavailable")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, configwriter.MaxConfigBytes+1))
	if err != nil || len(raw) > configwriter.MaxConfigBytes {
		return nil, errors.New("runtime config read failed or exceeded limit")
	}
	return raw, nil
}

func writerFailure(w http.ResponseWriter, r *http.Request, err error) {
	var conflict *configwriter.RevisionConflictError
	if errors.As(err, &conflict) {
		render.Status(r, http.StatusConflict)
		render.JSON(w, r, render.M{"message": "the mihomo config changed since it was read", "revision": conflict.Current, "save": "not_saved", "runtime": "not_attempted"})
		return
	}
	render.Status(r, http.StatusServiceUnavailable)
	render.JSON(w, r, render.M{"message": "configuration broker unavailable or request rejected; no direct-write fallback"})
}
func mutationState(result configwriter.Result) render.M {
	return render.M{"request_id": result.RequestID, "save": result.Save, "runtime": "not_attempted", "saved_revision": result.SavedRevision, "baseline_revision": result.BaselineRevision, "candidate_revision": result.CandidateRevision}
}

// finishMutation always preserves a saved/unknown receipt, including when a
// later read or runtime apply fails. Neither uncertainty nor rejection reloads.
func finishMutation(w http.ResponseWriter, r *http.Request, result configwriter.Result, err error, payload render.M) {
	if result.Save == configwriter.NotSaved && err != nil {
		var conflict *configwriter.RevisionConflictError
		if errors.As(err, &conflict) {
			writerFailure(w, r, err)
			return
		}
	}
	for key, value := range mutationState(result) {
		payload[key] = value
	}
	if result.Save != configwriter.Saved || err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		payload["message"] = "configuration not confirmed saved; reconcile disk revision before a deliberate retry"
		render.JSON(w, r, payload)
		return
	}
	payload["revision"] = result.SavedRevision
	if _, ok := payload["group"]; ok && len(result.SavedRevision) == 64 {
		payload["revision"] = result.SavedRevision[:32]
	}
	if err := writerApply(r.Context(), SavedRuntimeApplyRequest{ExpectedRevision: result.SavedRevision}); err != nil {
		render.Status(r, http.StatusInternalServerError)
		payload["runtime"] = "reload_failed"
		payload["message"] = "configuration saved but runtime apply failed"
		render.JSON(w, r, payload)
		return
	}
	payload["runtime"] = "applied"
	payload["runtime_revision"] = result.SavedRevision
	render.JSON(w, r, payload)
}
