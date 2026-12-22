package configwriter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

const Policy = "5gpn-inert-ast-v1"

var (
	ErrValidatorUnavailable   = errors.New("independent non-root validator unavailable")
	ErrPersistenceUnavailable = errors.New("trusted shared transaction backend unavailable")
	ErrInvalidVerdict         = errors.New("invalid or unbound validator verdict")
)

// Binding ties a verdict to immutable exact bytes and trusted release pins.
// Dialect and asset pins are chosen at startup, never by an API caller.
type Binding struct {
	Baseline, Candidate, Operation, Policy, Dialect string
	AssetCatalog, AssetGeneration                   string
}
type Verdict struct {
	Binding  Binding
	Approved bool
}

// Validator is an interface, not an isolation claim. No production adapter is
// provided: identity, sandbox, reverse socket and one-shot lifecycle must be
// independently implemented/verified before a verdict may authorize a commit.
type Validator interface {
	Validate(context.Context, Binding, []byte, []byte, []byte) (Verdict, error)
}

func operationBytes(op Operation) ([]byte, error) {
	var kind string
	switch op.(type) {
	case Import:
		kind = "nodes.import"
	case Update:
		kind = "nodes.update"
	case Delete:
		kind = "nodes.delete"
	case SetFallback:
		kind = "fallback.set"
	default:
		return nil, fmt.Errorf("unsupported operation")
	}
	return json.Marshal(struct {
		Kind    string
		Payload Operation
	}{kind, op})
}

// Validate checks contract binding only. It does not certify worker identity,
// isolation, references, protocol semantics, or grant filesystem authority.
// Implementations MUST honor cancellation; no abandoned goroutine is spawned
// here to disguise a hung worker as an isolated timeout.
func (p *Plan) Validate(ctx context.Context, worker Validator, trustedDialect string) error {
	return p.ValidateWithRelease(ctx, worker, trustedDialect, "", "")
}

// ValidateWithRelease binds the operation to independent startup catalog pins.
// Empty pins remain supported for legacy planner-only tests/callers, while the
// production backend supplies both release values on every worker request.
func (p *Plan) ValidateWithRelease(ctx context.Context, worker Validator, trustedDialect, assetCatalog, assetGeneration string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if worker == nil || trustedDialect == "" {
		return ErrValidatorUnavailable
	}
	binding := p.binding
	binding.Dialect = trustedDialect
	binding.AssetCatalog = assetCatalog
	binding.AssetGeneration = assetGeneration
	operation, err := operationBytes(p.op)
	if err != nil || digest(operation) != binding.Operation {
		return ErrInvalidVerdict
	}
	verdict, err := worker.Validate(ctx, binding, append([]byte(nil), p.baseline...), p.Candidate(), operation)
	if err != nil {
		return ErrValidatorUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !verdict.Approved || verdict.Binding != binding {
		return ErrInvalidVerdict
	}
	if verdict.Binding.AssetCatalog != assetCatalog || verdict.Binding.AssetGeneration != assetGeneration {
		return ErrInvalidVerdict
	}
	return VerifyDelta(p.baseline, p.candidate, p.op)
}

type SaveState string

const (
	NotSaved      SaveState = "not_saved"
	Saved         SaveState = "saved"
	CommitUnknown SaveState = "commit_unknown"
)

type RuntimeState string

const RuntimeNotAttempted RuntimeState = "not_attempted"

// Result deliberately separates disk durability from runtime apply. A future
// transaction must return CommitUnknown after uncertain publication/fsync,
// never report NotSaved or attempt an automatic racing rollback.
type Result struct {
	// RequestID identifies a broker exchange; never an idempotency promise.
	RequestID     string
	Save          SaveState
	Runtime       RuntimeState
	SavedRevision string
	// BaselineRevision and CandidateRevision remain available after uncertain publication.
	BaselineRevision  string
	CandidateRevision string
}

// Commit is intentionally blocked. There is no insecure in-process validator,
// direct-writer fallback, caller-selected filesystem path, or fake broker.
// Implementing persistence requires fixed trusted paths, a common lock for ALL
// writers, secure metadata/ancestor checks and tested CAS/backup/fsync/readback.
func (p *Plan) Commit(context.Context) (Result, error) {
	return Result{Save: NotSaved, Runtime: RuntimeNotAttempted}, ErrPersistenceUnavailable
}
