# Bounded API / CLI writer integration

2026-12-21. Preserved the existing dirty worktree; no commits, reset, deployment,
installation, activation, or production configuration access.

## Implemented boundary

- Managed node list, preview, import, same-name full-node update and delete now
  use the fixed `configwriter` authenticated broker client. The API no longer
  opens a legacy `nodes.Store`, persists YAML, creates backups, or performs a
  full parser call in its node/fallback handlers. There is no direct-write
  fallback. The parent's newly added `PreviewImportViaBroker` is connected to
  both HTTP preview and managed CLI dry-run.
- Fallback reads and writes use broker projections and `SetFallback`. The live
  `tunnel.IsClientRouteProxy` leaf check remains; provider-only leaves are sent
  unchanged rather than filtered down to static nodes. The independent broker
  provider-catalog gate is still unavailable, so such requests currently fail
  closed there. This is an unfinished compatibility gate, not a chosen product
  restriction. Historical `group` spelling, short fallback revision and long
  node revision remain. Shared-planner tests cover guards and MATCH suffix.
- Responses preserve transaction request ID, saved/baseline/candidate revisions,
  explicit `save`, and separate runtime state. Unknown/not-saved never reload
  and are never retried. A saved receipt is retained after projection or apply
  failure. Exact post-save node projections retain authorized complete Config,
  credentials and unknown nested fields. A newer/missing projection prevents
  apply rather than mislabeling a different generation as the saved result.
- Runtime apply rejects UID 0 before opening/parsing any bytes. Under the
  ordinary non-root service identity it bounds reads, checks the saved digest,
  parses those exact bytes, rechecks before apply and checks disk again after
  checked runtime apply. A concurrent changed generation is not reported as
  applied. This does not make an atomic transaction spanning disk and runtime;
  that remains deliberately separate.
- Managed CLI (default or exact `/etc/5gpn/mihomo/config.yaml`) uses broker list,
  preview and mutation, never the old Store constructors. It never applies
  runtime state. Explicit non-managed operator paths retain legacy behavior
  only for a non-root caller; root local parsing is rejected before Store/New.
  Existing explicit-path compatibility tests explicitly simulate that CLI
  identity gate while filesystem tests still use their actual process identity.
- `nodeinput` extracts the existing URI/base64/YAML normalization without
  adapters, executor/config/provider dependencies or constructors. It preserves
  complete mappings/credentials, existing URI schemes and subscription shapes,
  name/default normalization, prohibited virtual-network/h2mux import guards,
  and historical extraction of only `proxies` from whole subscription wrappers.
  Plain YAML tree/depth/node/key/reference budgets run before recursive work.
  Legacy converter raw-URI logging branches are preflighted with its exact
  standard-base64 branch rules so malformed credentials cannot be logged.
  This is **structural normalization, not semantic approval**; raw-input
  provenance is not bound by the normalized-operation broker contract.

## Verification

Final current-tree gates passed, including the added API direct-persistence
source regression:

- `go test ./5gpn/nodeinput ./5gpn/nodes ./5gpn/api -count=1`
  (`/tmp/writer-api-current-final.log`: 0.081s / 0.056s / 0.281s).
- `CGO_ENABLED=0 go test ./5gpn/nodeinput ./5gpn/nodes ./5gpn/api -count=1`
  (`/tmp/writer-api-current-static.log`: 0.084s / 0.047s / 0.239s).
- `go vet ./5gpn/nodeinput ./5gpn/nodes ./5gpn/api`
  (`/tmp/writer-api-current-vet.log`, exit 0).
- `go test -race ./5gpn/nodeinput ./5gpn/nodes ./5gpn/api -count=1`
  passed before the final source-only regression addition
  (`/tmp/writer-api-race.log`: 2.342s / 1.235s / 21.721s).
- `git diff --check` passed.

During concurrent parent validator edits, earlier reruns briefly failed in
`credentials.go` because `certPresent` was a node rather than boolean. That
shared dependency error was repaired outside this lane and all final gates
above passed; it is not a current blocker. Earlier failed logs remain in /tmp.

## Remaining gates / parent coordination

- Complete independent semantic validation and provider membership evidence are
  still fail-closed; preview availability does not authorize production writes.
- Current public writer client/preview/conflict symbols are Linux-only. This
  integration consequently needs parent-owned explicit non-Linux fail-closed
  client stubs (or an equally explicit build/platform boundary) before claiming
  cross-platform compatibility. Do not reintroduce direct persistence there.
- UID-0 rejection here covers API runtime apply and the legacy node CLI. It is
  not evidence that ordinary root startup, upstream root `-t`/reload paths,
  installers or other future root consumers were fixed; those are outside this
  lane's write scope and remain release gates.
- Socket/account/service deployment and full sealed validator functional
  compatibility remain independent gates. No end-to-end production or
  unprivileged full-runtime apply claim is made by injected handler tests.

## Platform boundary increment (2026-12-21)

Added platform-neutral writer declarations and `client_unsupported.go` for
`!linux`. API/CLI imports now compile on supported non-Linux targets while all
managed writer operations return `ErrWriterUnavailable` before any filesystem
open, parser, constructor, retry, or alternate persistence path. No direct-write
fallback is present. `RevisionConflictError`, `ErrConflict`, `ImportPreview`,
and `Reconciliation` declarations were moved out of Linux implementation files;
Linux behavior remains unchanged.

Verification:

- `GOOS=windows GOARCH=amd64 go test -c ./5gpn/configwriter` passed.
- `GOOS=darwin GOARCH=amd64 go test -c ./5gpn/configwriter` passed.
- `GOOS=windows GOARCH=amd64 go test -c ./5gpn/api` passed.
- Linux writer boundary/preview tests passed:
  `go test ./5gpn/configwriter -run 'TestProductionImportBoundary|Test.*Preview' -count=1`.
- `git diff --check` passed.

Cross-compiled binaries were not executed; no foreign-runtime test claim is
made. The earlier broker fixture overwrite was investigated: the only recorded
`// unused` write was this lane's accidental direct write to the untracked
`broker_linux.go`, documented in `docs/5gpn-broker-packaging-progress.md`.
No source-only regression test or build script was found that writes that file;
parent restored the broker source. This lane did not modify broker code.

## Managed CLI completeness (2026-12-21)

Added the missing typed CLI operations required by the installer boundary:

- `5gpn-nodes update --config /etc/5gpn/mihomo/config.yaml --revision <64-hex> --name <existing-name>` reads the full replacement node YAML from stdin, requires exactly one node whose name matches `--name`, preserves credentials and opaque fields, and sends `configwriter.Update` through the broker. The saved result includes `save`, `saved_revision`, `baseline_revision`, `candidate_revision`, `updated`, and the exact broker node projection when available.
- `5gpn-nodes fallback get --config /etc/5gpn/mihomo/config.yaml` (also accepted as `fallback-get`) uses `GetFallbackViaBroker` and returns the historical 32-hex revision plus leaf group.
- `5gpn-nodes fallback set --config /etc/5gpn/mihomo/config.yaml --revision <32-hex> --group <real-leaf>` (also `fallback-set`) sends `SetFallback` unchanged to the broker. Provider membership/catalog proof remains broker-owned; no static allowlist or DIRECT/group selector is introduced. The successful receipt exposes the fallback short revision and group while retaining full save/candidate/baseline fields.

All managed operations require the exact fixed managed path (or omitted
`--config`, which means managed mode). Nonmanaged local paths never implement
update/fallback commands. Root local parser rejection remains before `Store`.
Uncertain/not-saved receipts never read projections, apply, retry, or fall back
to direct persistence.

Exact command contract:

```text
5gpn-nodes update [--config PATH] --revision NODE_REVISION_64 --name NAME < node.yaml
5gpn-nodes fallback get [--config PATH]
5gpn-nodes fallback set [--config PATH] --revision FALLBACK_REVISION_32 --group LEAF
# aliases: fallback-get, fallback-set
```

Verification passed:

- `go test ./5gpn/nodes -count=1`
- `go test -race ./5gpn/api -count=1`
- `go vet ./5gpn/nodes`
- `GOOS=windows GOARCH=amd64 go test -c ./5gpn/nodes`
- `git diff --check`

Against the current packaging-child checkout, the consumer packages still
compile independently: `go test ./5gpn/nodes -count=1` and
`go test ./5gpn/api ./5gpn/nodes -count=1` pass, and `go vet ./5gpn/api
./5gpn/nodes` passes. The full writer package currently remains blocked by a
writer-test-only mismatch outside this lane: `transaction_linux_test.go:358`
passes a five-argument validator closure to the current four-argument
`workerFunc`; the exported CLI operation/client shapes themselves compile.
The related `NewBackend` fourth-admission-argument update is in the writer
child's test scope and was not changed here.

## Typed saved-runtime apply fence (2026-12-22)

Added `SavedRuntimeApplyRequest{ExpectedRevision string}` and exported
`ApplySavedRuntime(context.Context, SavedRuntimeApplyRequest)`. This is the
runtime companion interface for broker mutations: the request accepts only the
broker-confirmed full lowercase SHA-256, never a path or config bytes. The
handler seam `writerApply` calls the same typed path.

Runtime protocol:

1. Reject malformed/non-64-hex revisions and effective UID 0 before opening or
   parsing anything.
2. Serialize applies process-wide.
3. Read the fixed runtime config, verify its exact full digest, read and verify
   again before parsing, parse those bytes as the ordinary unprivileged runtime,
   then read/verify a further fence immediately before applying.
4. Apply with the checked runtime API only after all fences match.
5. Read and verify the fixed config after apply. Changed bytes/revision,
   cancellation, parse failure, apply failure, or read failure return an error;
   no runtime equality is claimed and no rollback/retry occurs.

`runtime_apply_test.go` provides sequencing doubles for the root identity,
invalid receipt, changed-before-parse, changed-before-apply, apply failure,
changed-readback, cancellation, and successful three-fence cases. The API
response contract remains `save=saved`, `runtime=applied`, and
`runtime_revision=<full SHA>` only after this helper returns nil; otherwise it
preserves the saved receipt with `runtime=reload_failed` or
`runtime=not_attempted`.

The validator package was subsequently repaired by its owner; current API and
CLI checks pass against the shared checkout. No validator or configwriter
source was changed by this runtime increment.

## Typed runtime seam refinement (2026-12-22)

The handler apply seam now takes `SavedRuntimeApplyRequest` rather than a bare
string. This prevents accidental future callers from passing a path/content
shape and makes the companion contract explicit:

```go
type SavedRuntimeApplyRequest struct { ExpectedRevision string }
func ApplySavedRuntime(context.Context, SavedRuntimeApplyRequest) error
```

`writerApply` passes `SavedRuntimeApplyRequest{ExpectedRevision:
result.SavedRevision}` only after a broker `Saved` receipt. The runtime helper
rejects malformed receipts and root before opening; serializes the full
read/parse/apply/readback sequence; verifies the digest and exact bytes before
parse, immediately before apply, and after apply. It does not retry, rollback,
or report equality after any failed fence or apply error.

The new sequencing tests use read/parse/apply doubles only and label the
successful, root, invalid receipt, changed-before-parse, changed-before-apply,
apply-failure, changed-readback, and cancellation cases. They do not claim live
mihomo runtime proof.

The validator child has since restored its package. The runtime HTTP endpoint
and managed controller bridge described below now pass API, CLI and route tests,
race checks, and vet in the current shared checkout. This lane did not edit
configwriter, validator, command, or main source.

## Authenticated managed runtime endpoint (2026-12-22)

Added `POST /5gpn/runtime/apply`, mounted inside the already authenticated
controller route group. It adds no listener or credential. The bounded strict
JSON contract is exactly:

```json
{"expected_revision":"<64 lowercase hex SHA-256>"}
```

Unknown, duplicate, case-alias, missing, invalid UTF-8, trailing, oversized,
query-parameter, and non-string/invalid-revision requests are rejected before
apply. The handler accepts no path or config body. Success includes
`runtime=applied`, `runtime_revision`, and `disk_revision` after the typed apply
helper verifies post-apply disk bytes. Ordinary failure reports
`runtime=not_applied`; an error after the runtime apply call began is reported
as `runtime=apply_unknown` with neither equality field. Underlying errors are
not exposed.

The helper now rejects when either real or effective UID is zero, checks the
literal managed config path `/etc/5gpn/mihomo/config.yaml`, and uses
`route.ApplySavedManagedConfig`, not an executor-only call. That bridge requires
managed-distribution mode and routes through the existing controller/data-plane
hot apply lock and managed checks. It therefore does not bypass controller,
TLS, external-UI or named-listener handling.

Tests cover strict HTTP request shape and response state, root identity values,
changed fences (including changes during parse), read/parse/apply errors,
cancellation, and real-mutex concurrent serialization. API handler tests use
apply doubles; a `hub/route` test proves the actual controller authentication
group rejects missing/wrong credentials before endpoint execution. These are
not a live production service apply proof.

Verification after this increment:

- `go test ./5gpn/api ./5gpn/nodes ./hub/route -count=1` passed.
- `go test -race ./5gpn/api ./5gpn/nodes ./hub/route -count=1` passed.
- `go vet ./5gpn/api ./5gpn/nodes ./hub/route` passed.
- `git diff --check` passed.

## Test-tagged companion/Core loopback interoperability (2026-12-22)

Added a local-only integration bridge at `hub/route/runtime_integration_bridge.go`
with the mandatory `fivegpn_integration` build constraint. It exposes only
`FixtureAuthenticatedRouterForIntegration(secret) http.Handler`, implemented by
the actual private `routerWithUI(false, secret, "", Cors{}, "")` constructor.
It starts no controller listener and has no runtime mutation hook. `go list`
confirms the bridge is in `IgnoredGoFiles` for the ordinary package build and
in `GoFiles` only when `-tags=fivegpn_integration` is supplied.

The API-tagged integration test reads the existing companion `install.sh`,
extracts the actual authenticated curl helper and `fivegpn_apply_saved_runtime`
adapter, and invokes that shell function in a bounded bash subprocess. Curl
uses a short-lived self-signed fixture TLS certificate and loopback-only Core
HTTP server; the test uses neither a proxy nor a production controller.
Fixture bearer values and temporary certificate material are confined to the
test temp directory/subprocess, and are checked absent from captured output.
The subprocess has an eight-second deadline and process-group kill cleanup;
per-curl requests are bounded, and the test server has bounded header/idle
lifetimes.

The actual Core router/authentication/HTTP runtime handler and actual companion
shell request/receipt logic interoperate in this harness. Only the final
runtime effects are injected: API `writerApply` is a fixture returning success,
pre-apply rejection, or uncertain-apply error. No config read, mihomo runtime
apply, broker action, privileged service, install, or production path is used.
Cases prove bound success, wrong-bearer denial before fixture apply, uncertain
and rejected fixture results with exactly one HTTP/apply call, and actual API
rejection of oversized, malformed-envelope, and unknown-field requests. This
is test-build interoperability evidence, not sandbox proof, production
runtime-apply proof, or full managed-service proof.

Run with:

```sh
go test -tags=fivegpn_integration ./5gpn/api \
  -run TestCompanionRuntimeAdapterAgainstAuthenticatedCoreLoopback -count=1
```
