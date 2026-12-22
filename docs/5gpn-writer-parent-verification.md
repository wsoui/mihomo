# Parent verification and integration notes — 2026-12-21

The original user task remains unfinished; no production changes, installation,
service activation, commit, push or history rewriting are authorized by this note.

## Revision-conflict transport correction

Inspection found that Backend returned only ErrConflict and the broker converted
all failures to an opaque rejection. This loses the existing API's 409/current
revision contract. Added a typed RevisionConflictError carrying only the current
verified managed-file digest. The broker transports the digest only on a definite
not_saved CAS failure, with a fixed error discriminator. The client validates the
entire receipt and exposes full node versus historical short fallback revisions.
Malformed or contradictory conflict receipts remain commit_unknown, not_saved
is never inferred from an invalid response, and there are no retries.

Tests added in configwriter/conflict_linux_test.go exercise actual broker/backend
stale node and fallback mutations with unchanged on-disk bytes, plus malformed,
missing, contradictory and wrong-discriminator conflict replies.

Parent-run evidence:
- `go test ./5gpn/configwriter -count=1`: passed, 1.755s.
- `go test -race ./5gpn/configwriter -count=1`: passed, 23.188s.
- `go vet ./5gpn/configwriter`: passed.
- `git diff --check`: passed (at this increment; concurrent work remains separate).

README obsolete statements about missing installer source and nonexistent
transaction/transport tests have been corrected; historical whole-repository
validation is explicitly scoped to the original planning slice, not current work.

## Parallel nonoverlapping work ownership

- Existing validator implementer: pure protocol/transport options and compatibility
  corpus; semantic approval remains disabled pending complete proof.
- API/CLI implementer: managed consumers, pure normalization and tests; no edits to
  writer/validator; report missing narrow broker operations for parent integration.
- Independent read-only reviewer: transaction and activation/client invariants.
- Parent: broker protocol fixes/integration and independent verification.

## Independent QA fixes and real preview

The read-only reviewer found two P2 interface/resource defects; both are now
implemented with focused regressions:

- Lost mutation replies do not contain a candidate hash. Reconciliation now
  accepts an absent candidate and the original public node/fallback baseline.
  `CandidateKnown=false` is distinct from a known mismatch. The actual lost-reply
  test now reconciles using only that available client information; observation
  never claims which writer committed, durability, or runtime application.
- Backup enumeration is batch-based and checks cancellation before batches and
  entries. Limits are 64 names/batch, 1024 directory entries, 64 backups and an
  explicit aggregate byte budget. Excess unrelated files and cancellation during
  a scan abort before publication without deleting unrelated objects. This is
  bounded root effort, not a claim that service-writable state cannot cause DoS.

Parent-run QA-fix gates passed: normal writer 1.970s, race 23.526s, vet and
whitespace check. They do not cover actual failed kernel I/O/process-death tests.

Added `PreviewImportViaBroker` and narrow `nodes.preview`: fixed snapshot and CAS
under common lock, independent semantic validation, stable baseline recheck,
full authorized candidate node projection and bound candidate digest, no
publication/backup. Positive tests use sequencing doubles only; production
semantic approval remains disabled. Stale and negative-verdict previews reject.
Normal writer suite passed 2.007s after this addition; writer race passed
23.086s, vet and whitespace check passed. API implementation owns wiring the
preview handler to this function.

## Broker source recovery and integrated verification

An integration check found `configwriter/broker_linux.go` replaced with exactly
`// unused` (9 bytes, mtime 2026-12-21 23:22:31 +0800). This was outside assigned
worker write scopes. Cause is not established. Parent restored the previously
inspected protocol/queue/admission/client contract, retaining preview and typed
conflict fields; no Git reset, commit, production file or unrelated edit used.
Workers were notified and asked to check fixture isolation/source overwrite.

After recovery, parent independently ran:

- `go test ./5gpn/configwriter ./5gpn/configvalidator/...
  ./5gpn/api ./5gpn/nodes ./5gpn/nodeinput -count=1`: all passed.
- Same package set with `go test -race ... -count=1`: all passed; writer 23.528s,
  validator 14.335s, wire 2.651s, API 21.806s, nodes 1.304s, nodeinput 2.209s.

- Full repository `go test ./... -count=1 -timeout=6m` also passed; parent
  collected the terminal `CURRENT_FULL_REPOSITORY_PASS` result at 23:35.
  Log: `/tmp/5gpn-writer-current-full-20261221.log`.

These prove this coherent checkpoint, not later concurrent edits. API/CLI now
actually use broker clients with same-name full-node YAML, preview and explicit
save/runtime results; semantic approval and deployment remain disabled. Current
follow-ups separately own cross-platform client stubs, trusted asset evidence,
broker executable/packaging, and companion installer migration.

No previous child report alone establishes production sandbox isolation,
provider catalog trust, full semantic compatibility or coordinated writer safety.

## Parent full-repository checkpoint — 2026-12-22 01:17 +0800

Parent collected the terminal result of `go test ./... -count=1 -timeout=6m`:
`CURRENT_FULL_EXIT 0`. Log: `parent-current-full-test.log` in this checkout.
Writer, validator, API, nodes and checker-command packages all passed in this
checkpoint, including the previously failing reconciliation admission test.
This run is not a full-repository race test or a production/interoperability
proof. It does not certify later concurrent source changes.

The read-only whole-config broker/frontend is implemented, but its positive
receipt tests use a synthetic full-check validator. Production semantic approval
remains unavailable, deliberately fail-closed. Trusted writer-side asset catalog
and generation propagation/commit fencing and further validator compatibility
work continue in separate lanes. Companion authenticated apply transport passed
offline doubles only; live interoperability and real sandbox deployment remain
unverified. No installation, production mutation, service action or commit was
performed for this checkpoint.

## Integrated asset/group checkpoint — 2026-12-22 01:39 +0800

After the startup asset catalog/generation binding and outbound-group pure
compatibility increment, parent independently ran the affected integration set.
Both terminal commands returned 0:

- normal: `go test ./5gpn/configwriter/... ./5gpn/configvalidator/... ./5gpn/api ./5gpn/nodes ./cmd/5gpn-config-check ./cmd/5gpn-config-writer ./cmd/5gpn-config-validator -count=1 -timeout=2m`
- race: same set with `-race` and `-timeout=3m`

Logs: `parent-joint_normal.log` and `parent-joint_race.log` in this checkout.
This verifies current source for those packages, not production deployment,
asset freshness rotation fencing, full semantic approval, or live installer
interoperability. Those remain open gates.

## Final current-source regression after rule-provider and release-state fixes

Parent reran verification after both lanes reconciled the concurrent edits.
All terminal results were successful:

- Full repository `go test ./... -count=1 -timeout=6m`: exit 0; see
  `parent-final_normal-20261222.log`.
- Affected-package race suite (`configwriter/...`, `configvalidator/...`, API,
  nodes and checker/writer commands): exit 0; see `parent-final_race-20261222.log`.
- Matching `go vet` package set: exit 0; see `parent-final_vet-20261222.log`.

This is the current integrated code checkpoint. It still does not establish
complete semantic equivalence, an accepted production full-config verdict,
real systemd/sandbox deployment, live installer HTTP interoperability or
publication coordination against arbitrary/non-cooperating root writers. Those
remain intentionally fail-closed / unverified; no production, install, service,
commit or push action was performed.


## Read-only whole-config operation admission — 2026-12-22

Parent inspected the independent worker union and found the frontend's closed
`config.validate` request still fell into the unknown-operation rejection.
Added an explicitly byte-exact `{"Kind":"config.validate","Payload":{}}`
no-op branch in `configvalidator/operation.go`: baseline and candidate bytes must
be identical, payload encodings/fields cannot vary, cancellation and the static
node budget are enforced. All existing static nodes are returned to the option
gate; it does not inherit the changed-node shortcut or trusted-baseline authority.
No adapter/runtime constructors, filesystem access or new dependencies were added.

New dedicated tests cover the no-op, all-node option checks, alternate/mixed/null/
duplicate controls, whitespace-only candidate changes, protected edits, malformed
or oversized node containers, cancellation, pinned asset proof and generation
mismatch. Focused normal tests and the mutation/asset/no-op regression race tests
passed; `go vet ./5gpn/configvalidator/...` passed.

This repairs operation staging only. `Validate` and `ValidateWithAssets` still
reject semantic approval, including after successful staged checks. Existing
unsupported nodes, complete rules/geodata/provider semantics and other full-config
gates remain unresolved. No new positive production capability, deployment,
service operation, installer run, commit or push is implied.


## Classical rule admission integration checkpoint — 2026-12-22

The completed pure static rule-constructor and restricted classical provider stage
was integrated with the current writer, API, node, route and checker packages.
Parent ran the affected normal suite, exit 0; log: `parent-rule-integration-20261222.log`.
`git diff --check` also passed.

This confirms the current source compiles and its tests agree across the new rule
stage and broker/API operation staging. It does not grant semantic approval: the
validator still returns a deliberate semantic validation unavailable error.
YAML/MRS provider content, geodata/ASN, provider cache provenance, dynamic group
membership/filter effects, full outbound constructor semantics, runtime matching
and deployment/live interoperability remain open.


## Cumulative group-filter compile budget — 2026-12-22

Parent added pure group-filter work caps spanning all groups and both filter
fields in a single compatibility pass: at most 128 regex compiles, 64 KiB of
cumulative pattern input, and 64 opening parentheses per pattern. Existing
16 KiB/expression and 128 split-part limits remain. Opening parentheses are
counted lexically, including literals; this is an explicitly narrower bounded
subset, not a runtime dialect restriction. Compiles retain `regexp2.None`; no
regex is matched, and cancellation is checked before and after compilation.
The external worker watchdog is still required; caps do not make the regex
parser interruptible or prove exact memory/CPU limits.

New tests cover at-limit and excess counts/bytes/structure, cross-group and
filter/exclude-filter accumulation, tree preservation and enforcement through
the reference gate. Group-focused normal and race tests passed; validator/wire
vet passed. This proves syntax/work admission only, not ordered dynamic group
membership, runtime filter results, or full semantic approval.


## Corrected release lifecycle coverage — 2026-12-22

The first lifecycle-test draft used label names while directly holding only the
base shared lease; parent review rejected that as insufficient evidence. It was
replaced with bounded tests that invoke actual `Read`, `previewImport` and
`checkConfig` paths. Read blocks behind the held config lock after obtaining its
release lease; preview and check pause in sequencing-validator fixtures. Each
case asserts an exclusive publisher cannot enter while the operation is held,
then cancels the real operation and verifies publication can acquire. Additional
tests cover pre-publication cancellation preserving config bytes and successful
durable generation change preventing the old broker from resuming. They do not
claim a post-rename publisher-failure injection.

Writer normal/race/vet, packaging checks and `git diff --check` passed on the
corrected test source. No actual release publication or service operation was
performed. Existing transaction failpoint tests exercise config mutation stages,
not release-state publisher crash recovery.


## Narrow plain HTTP/SOCKS5 constructor profile checkpoint — 2026-12-22

Validator added a source-fenced pure constructor-admission subset for non-TLS
`http` and `socks5` proxies with no enabled `smux` wrapper, integrated after
bounded schema decode. It retains source weak-decoder/default behavior and
constructor permissiveness for server/port values, HTTP headers, SOCKS5 UDP and
common dialer options. TLS-disabled credential/verifier values are decoded by
the schema but not parsed or opened because the pinned constructors ignore them
when TLS is off. No dialer-name resolution or network/TLS behavior is claimed.
The existing stricter disabled-h2mux exclusion remains documented policy.

Normalized source snapshots cover parser dispatch, both constructors, their common
base/dialer helpers and wrapper branches; drift negative controls and weak-decode
fixture matrix passed, as did focused validator normal/race/vet. This narrow stage
is constructor admission only, not whole-config semantics. TLS-enabled and enabled
mux remain outside this profile; global provider/group/rule/reference/baseline and
deployment gates continue to reject full approval.

## Test-build Core route + companion shell interoperability — 2026-12-22

Added `fivegpn_integration`-only router bridge and API integration test. Ordinary
`go list` reports the bridge and integration test as ignored; they enter only under
the explicit tag. The tagged harness runs the actual companion shell adapter
function in bounded bash subprocesses. Its curl client performs actual HTTPS over
loopback TLS to the actual Core controller router, registered runtime endpoint and
authentication middleware. Only the endpoint's final runtime effect is injected
through the existing package-private `writerApply` test seam. No managed config is
read or written and no live mihomo apply occurs.

Real test-build HTTP/auth/shell cases passed for bound success, wrong bearer denied
before apply, unknown/uncertain and pre-apply failure with one request/no replay,
and malformed, unknown-field and oversized request rejection. Focused tagged
normal/race tests, tagged vet, ordinary integration-package tests and build-tag
visibility checks passed. This proves test-build transport/auth/adapter
interoperability only—not production runtime apply, sandboxing, service behavior,
or install readiness.


## Plain-proxy drift-fence review — 2026-12-22

Read-only review found two future-drift coverage gaps, not a present constructor
profile mismatch: the DNS preference source snapshot fenced only the text decoder
function and the manifest asserted file count rather than exact declaration-key
inventory. Parent added normalized snapshots for `DNSPrefer.String`, its enum
constant group and lookup map; lookup and enum/map mutation negative controls;
and exact expected source-file/declaration key sets. Focused
`TestPlainProxyAdmissionSourceParity` passed. The disabled-h2mux narrower-than-source
policy is explicitly stated in code/docs and has a regression fixture.

This closes source-fence bookkeeping for the narrow profile. It does not supply
an independent runtime-constructor oracle and does not expand profile scope or
semantic approval.


Parent post-fence source checkpoint: current validator and wire normal suites,
race suites, targeted vet and `git diff --check` all exited 0 after the DNS source
snapshot and exact key inventory correction. Logs `parent-source-fence-normal-20261222.log`,
`parent-source-fence-race-20261222.log`, and `parent-source-fence-vet-20261222.log`.
These logs describe validator code only; this was not a new whole-repository race
run and no semantic approval/deployment claim changes.


## Finite group-membership parent checkpoint — 2026-12-22

Current membership/profile tests passed after a test-only HTTP header fixture
was corrected from a string sequence to the actual HttpOption map[string]string
schema. No schema/decoder policy was weakened to make that fixture pass.
Validator/wire normal: 0.677s / 0.068s; race: 13.630s / 2.378s; vet and diff
check exit 0. Focused membership and plain-profile tests also passed with
with_gvisor tag (0.041s; this is tag compatibility, NOT gVisor execution or
isolation proof). Logs parent-membership-final-{normal,race,vet,static,diff}-20261222.log.
Earlier current implementation writer/API/command regression exit 0 (writer
12.681s, API 0.246s; config-check/config-writer commands passed). The subsequent
changes were tests/docs only. No new whole-repository pass claimed here.

Added explicit no-approval tests for both exact no-op Validate and pinned asset
ValidateWithAssets while the provider-free group profile succeeds. Cancellation
is covered before entry and during membership expansion, aggregate exhaustion
across 110 groups, and plain HTTP/SOCKS5 post-decode cancellation. Profile
unsupported remains distinct from success; final semantic denial is unchanged.
Independent code review and read-only isolation-environment QA remain pending.


## Review follow-up and isolation evidence — 2026-12-22

Independent review found no blocking correctness/security defect. Parent added
its non-blocking requested coverage: compatible-provider constructor and ordered
`baseProvider.Proxies` source snapshots plus a mutation negative control; a
discriminating unsorted-static output test; unsupported-filter cases proving
explicit missing references and group/dialer cycles still fail; and a generated
fallback collision case with a same-named provider. Focused review tests passed.
Current validator/wire normal 0.741s/0.074s, race 13.670s/2.362s, targeted vet
and diff check exit 0; writer/API/config commands normal exit 0 (12.963s,
0.249s, 0.039s, 0.004s). Logs `parent-final-membership-{normal,race,vet,diff}-20261222.log`
and `parent-final-writer-api-20261222.log`.

Read-only host QA found no production worker-isolation proof. systemd 257 and
systemd-analyze/systemd-run are present, but strace and bwrap are absent; the
three shipped unit names are not installed (`LoadState=not-found`). Current
process is root with NoNewPrivs=0, Seccomp=0 and nonzero capabilities, so this
host is not the intended sealed worker. Existing tests prove only supplemental
filter denial and sealed transport in deliberately bypassed admission paths;
package normal/race logs do not prove those individual SIGSYS subtests, and
race/cgo intentionally skips sealed-worker execution. The existing image binary
predates current changes and has no `/assets`; it is not evidence for this tree.
No service was started and no files changed by QA.

The smallest safe optional check is the existing filter denial subtest in an
ordinary unprivileged disposable checkout; this root Gateway host is unsuitable
for treating that result as deployment proof. The real missing gate is an
explicitly authorized disposable systemd VM with matching current binaries,
root image, fixed accounts/groups/directories, pinned assets and units, proving
actual activation, peer identities, capabilities/NNP, mount/network limits,
descriptor inventory, pre-input sealing, resource limits and restart behavior.
Arm64 remains unproven. No deployment, install, service, production, permission,
commit, push or reset operation occurred.


Post-review whole-repository ordinary regression on the current tree completed
with EXIT 0 at `parent-final-full-normal-20261222.log` (including validator,
writer, API, command, listener and transport packages). This is the final
ordinary source-tree test evidence; it does not alter the deployment or
semantic-approval blockers above.


## Current unprivileged supplemental-filter execution — 2026-12-22

Parent built a CGO_ENABLED=0 test executable in a new disposable /tmp directory
and executed it as existing nobody:nogroup (65534:65534), cleared supplementary
groups, with no-new-privs via setpriv. No accounts, service, permissions, image
or production files were changed. All eight TestPostConnectFilter denial
subtests ran (not skipped) and passed their SIGSYS assertions: open, write-open,
inet, unix, exec, fork, credentials, other-thread. Verbose current evidence:
`parent-unprivileged-filter-denial-20261222.log` (EXIT 0). The runtime/credential
constructor test branch was explicitly excluded.

The same disposable unprivileged executable ran TestSealedRealTransport valid,
malformed and stalled subtests with EXIT 0; see
`parent-unprivileged-sealed-transport-20261222.log`. Production VerifySandbox
admission is deliberately bypassed in these existing tests. They prove only
supplemental seccomp denial plus sealed Unix framing/semantic decline/cancel
compatibility, NOT real installed unit/root-image admission, mount isolation,
FD containment, provider constructor equivalence or deployment. The real
systemd VM and arm64 gates remain open. Provider-order changes now in progress
are outside the binary captured for this checkpoint.


## Ordered provider plan post-filter parent evidence — 2026-12-22

Added `provider_membership_sealed_linux_test.go`: synthetic pinned provider
fixtures are prepared before the supplemental filter; bound evidence, necessary
transaction checks, exact duplicate/order-preserving membership, no-approval
and cancellation are exercised after seal. No runtime adapter/config/provider
constructor or credential parser is executed. Built CGO_ENABLED=0 current test
binary and ran the focused test as nobody:nogroup, clear groups, NNP via setpriv
in new /tmp scratch. Test actually ran (not skipped), EXIT 0. Evidence
`parent-sealed-provider-membership-20261222.log`. This test deliberately bypasses
production Sandbox/FD admission, so no full systemd/root-image/mount/FD or live
provider synchronization claim follows. Independent provider code review and
FD-boundary implementation remain in progress.


## Parent unprivileged FD gate execution — 2026-12-22

Parent independently compiled the current static validator test binary, then ran
TestWorkerFDAdmission (24 modes), TestWorkerFDLiveConnection (8 modes, including
actual FD-plus-seal), and TestWorkerFDStaticRestriction as nobody:nogroup with
cleared supplementary groups and NNP in a disposable /tmp directory. All tests
actually ran, none skipped, EXIT 0. Evidence
`parent-unprivileged-worker-fd-20261222.log`. Helpers use null stdio and exit
status only; subprocess descriptor inheritance was explicitly limited via
Python close_fds=True, not by relaxing production admission. Exact disposable
endpoint positive tests and fixed production-endpoint rejection are distinct:
this does not prove the installed full production root-image/unit/mount gates
or a fixed-endpoint positive deployment. Independent FD review is in progress;
provider review's two medium findings are being fixed, so this checkpoint is
not a final integrated tree/test or completion claim.


## Post-P2 / FD-review integrated checkpoint — 2026-12-22

This section supersedes earlier “final” source-tree claims for the provider/FD
increment: those earlier whole-repository results predate the last changes.
Provider P2 follow-up adds raw group/reference/provider-key shared-budget and
cancellation preflight before decode/collection, plus complete provider schema
and tag inventories (12 files / 24 declarations) and concrete filter-tag drift
controls. Independent FD review found no high/medium production correctness or
authority-bypass finding. Parent closed its test-only ABI always-reject and
extra-connection lifetime findings, and clarified that “many” rejects excess
authority without directly covering enumeration-bound branches. Writable hostile
stdout/stderr and connected-socket no-output checks remain present.

After these final test changes, parent executed the following with close_fds=True:

- Normal tests: validator/wire, writer, API, nodes and all cmd packages — EXIT 0.
- Same package set with the race detector — EXIT 0.
- Same package set with go vet — EXIT 0.
- Tracked git diff --check — EXIT 0.
- Separate gofmt and trailing-whitespace checks for all untracked validator Go
  files — clean (tracked git diff alone does not cover them).

Logs: `parent-post-review-final-{normal,race,vet,diff}-20261222.log`,
`parent-post-review-final-untracked-format-20261222.log`. The JSON summary
`parent-post-review-final-summary-20261222.json` records source hashes and no
source changes during these checks. Race/cgo passes do not prove sealed/static
execution.

Separately built the current CGO_ENABLED=0 validator test binary and ran it as
existing nobody:nogroup with cleared supplementary groups and no-new-privs, null
helper stdio and close_fds=True. All 24 FD admission modes, 8 live-connection
modes (including actual seal), 3 writable hostile-stdio/no-output cases, ABI
restriction and sealed provider membership actually ran and passed, none skipped.
Build and execution EXIT 0: `parent-post-review-final-unprivileged-20261222.log`.
Scratch: `/tmp/5gpn-final-static-b939d281de`. No account/permission/service change
was needed. The endpoint positives are disposable test-only paths and the sealed
provider test bypasses full production admission.

Semantic approval is still unavailable (`Validate`/`ValidateWithAssets` decline);
regex/type-filter and runtime constructor equivalence remain uncertified. Actual
production systemd/root-image/mount/account/asset/fixed-endpoint positive admission
and arm64 execution still require an explicitly authorized deployment-equivalent
environment. No install, service action, production/config/token/permission
change, commit, push or reset occurred. Whole-repository current-tree check and
independent provider P2 closure review were still pending at this checkpoint;
completion evidence will be appended rather than inferred from prior runs.


## Independent provider P2 re-review — 2026-12-22

A second read-only review of the completed provider P2 follow-up found no
actionable defects. It confirms pre-decode raw budget/cancellation checks, the
shared counter through provider collection/leaf insertion/membership expansion,
provider-key preflight before catalog allocation, no partial catalogs on errors,
the exact 12-file/24-declaration source fence including complete schema/tag
declarations and the filter-tag drift negative control. Both validator
entrypoints remain fail-closed with no approval. This closes those two scoped
review findings only; it does not claim yaml.v3 internal allocation bounds,
runtime constructor equivalence or filter semantics. The independent review did
not repeat heavy tests; it inspected current code and existing post-fix logs.

The current whole-repository ordinary test run is still in progress as of this
checkpoint; its completion result will be appended separately.


## Current-tree whole-repository regression completion — 2026-12-22

The post-review `go test ./... -count=1 -timeout=5m` command completed on the
current tree with EXIT 0. Full output is `parent-post-review-final-full-20261222.log`;
the tail includes long-running listener and transport packages and all passed.
This follows the already recorded post-review targeted normal/race/vet/diff
checks and unprivileged CGO-disabled FD/stdio/provider execution. Independent
provider P2 re-review also found no actionable defect. This closes the local
source-tree implementation/test increment; it does NOT change the semantic
no-approval result or prove production isolation/deployment.

Still outside this environment: fixed production endpoint positive admission in
the matching minimal root image and real systemd unit/mount/account/capability
configuration; actual arm64 execution; full runtime constructor/provider refresh
semantics and regex/type-filter membership. These require separate evidence and
authorized deployment-equivalent infrastructure. No production change or
install/service/permission/account action was performed.


## Release publication interruption checkpoint — 2026-12-22

Added ten private failpoint failure/cancellation cases at staged fsync, before rename, after rename, directory fsync and readback. Pre-rename errors retain old metadata; post-rename errors leave new metadata observable but do not adopt it into the failed lease. Tests verify the exclusive lease remains held until caller Close, old brokers/startup pins reject changed state, config bytes stay unchanged and staging files do not leak. Matching independently supplied next pins can observe metadata after offline reconciliation; this is not resource provenance or crash-durability proof.

Focused normal/race tests EXIT 0 (`/tmp/release-publication-boundaries-{normal,race}.log`). Full writer normal/race/vet EXIT 0 (`/tmp/release-publication-full-{normal,race,vet}.log`), terminal receipts independently collected after interruption. No production action, install, service/account/permission change, commit or push. The earlier whole-repository result predates this increment; it is not claimed as current-tree final evidence. FD follow-up and independent publication/whole-task audit remain pending.


## Continued whole-task local closure work — 2026-12-22 evening

The original delivery remains open, not merely waiting on deployment authority.
Independent whole-task audit confirms checker/CLI/runtime endpoint and broker
release leases already exist, but complete semantic capability, actual resource
publisher integration, unified packaging/bootstrap and bounded audit/resource
evidence remain engineering gaps. It found a concrete receipt interleaving:
legacy route apply can replace runtime after saved apply releases the route lock
and before its disk-only final observation. That finite fix is in progress.
Do not treat historical “endpoint missing” statements as current.

Parent added private names-only `membershipCoverage` accounting. Planner
unsupported results now count as unknown rather than being discarded. The
reference walker publishes coverage only if its entire graph succeeds; bound
asset checks forward it only under current binding/generation checks. Both
validator entrypoints carry the counts into an unconditional no-approval gate,
which reports a generic incomplete-membership reason when appropriate. Zero
unknown groups is NOT complete protocol/config semantics and never approves.
Tests cover static/provider profiles, filter/exclude/type-filter unknowns, both
entrypoints, failed reference graphs, cancellation, stale assets, and explicit
no-approval for all counter states. Current validator/wire normal/race/vet EXIT 0
in `/tmp/5gpn-membership-coverage-{normal,race,vet}.log`. Independent review pending.

FD test-only follow-up returned six new subprocess cases: concurrent direct and
cancellation-driven close under RawConn lifetime barriers, missing actual epoll,
eventfd and pair, and actual eventfd NONBLOCK mutation/restoration. Child reports
normal count10, race count2, full CGO-disabled validator/wire/worker command, vet,
nonroot NNP static/race execution and arm64 compile passed. It does not inject a
hook inside production's verifier callback or prove arm64 execution/production
endpoint. Production ABI gates were unchanged.


The current CGO-disabled test binary was also executed as numeric UID/GID
65534 with cleared supplementary groups, NNP and close_fds=True after these FD
and coverage additions; EXIT 0, no skips. It actually ran the concurrent-close/
cancellation, missing runtime poller FD/pair, O_NONBLOCK mutation/restoration,
writable stdio sentinel/no-socket-output, membership unknown propagation and
sealed provider tests. Evidence: `parent-evening-coverage-fd-unprivileged-20261222.log`.


## 19:xx integration handoff — 2026-12-22

Received all four prior child results; none is still pending:
- Independent read-only membership coverage review found no actionable defect.
  Narrow discarded-supported/unknown-propagation issue closed; complete semantics
  remain open. Parent race/vet had in fact completed successfully after briefing.
- Saved-runtime route fence now spans apply and synchronous final observation.
  Constructor-free sequencing doubles cover competing legacy PUT/PATCH, lock
  release and guard rejection; a deliberately broken overlay fails both races.
  Child normal/race/vet passed in runtime-receipt-fence logs. Parent independent
  integration review is in progress, not presumed complete.
- Fixed broker command wires a best-effort fixed-schema redacted audit sink.
  Capacity64, drop-newest, one consumer, nonblocking handoff/shutdown, no durable
  audit guarantee. Child actual broker doubles/canaries/saturation/error tests,
  normal/race/vet passed. Parent integration review is in progress.
- Inert releasebundle source builder reuses prior scripts, emits selected two
  architecture mapping trees and closed file/directory inventory. Child16 tests
  and disposable real both-arch build/verify passed; no binaries executed.
  Synthetic pins/Core placeholder are not release provenance. Actual publisher,
  bootstrap and refresh orchestration remain unsolved. Independent review pending.

Parent launched broad repository normal/race/vet in one wrapper. Ordinary tests
finished EXIT0 in `/tmp/5gpn-integrated-normal-20261222.log`. The wrapper was
then deliberately terminated and terminal cleanup confirmed before completion
of later phases: broad suites cannot be the required constructor-free runtime
proof. Do NOT report broad race/vet completion from that wrapper. The run did
not write source and does not establish source-constructor equivalence.
A subsequent selected regex was found too narrow (end anchor excluded suffixed
route/audit tests); its no-tests-to-run packages are NOT coverage. Corrected
explicit prefix integration normal/race is separately tracked in
`/tmp/5gpn-receipt-audit-integrated-{normal,race}-20261222.log`.
Whole-repository static `go vet ./...` and tracked `git diff --check` actually
completed EXIT0 in `/tmp/5gpn-all-vet-20261222.log` and
`/tmp/5gpn-diff-check-20261222.log`.

Corrected prefix-selected receipt/audit integration normal and race both EXIT0;
verbose logs show actual route PUT/PATCH exclusion, observation contract,
nonroot guard, authenticated companion loopback adapter and broker audit cases,
not just package compilation. These do not execute full runtime constructors.

### Actual publisher integration: precise current design conflict

Source inspection of companion install.sh: install_mihomo (5095+) still calls
publish_executable, while full_install (11736+) holds installer/cert locks and
then changes identities/executables/assets/config/units before start_services.
It has no ReleasePublication Go capability. The source-only inert bundle adds
no installer/bootstrap/publisher (by design); its Core hash is external, and it
contains neither actual Core nor active.json/lock provisioning. Existing
RELEASE-PUBLICATION explicitly forbids a new publisher executable/RPC/path
surface. A shell flock wrapper alone would neither reproduce trusted dirfd/
inode admission nor permit Publish under a retained Go lease; acquiring it
after existing install/config locks would also invert the prescribed order.
Therefore this is not a few missing shell calls and cannot be honestly closed
by metadata tests, bundle creation, a generic exec launcher or a copied flock.
It needs a reviewed fixed resource-publisher interface and coherent bootstrap
state/identity lifecycle before real integration, while production execution
remains separately unauthorized. This inspection made no companion edits.


## Release bundle independent review fixes and group-filter subset (2026-12-22)

Independent bundle review found four actionable issues. The source builder now:
- selects an existing absolute Go1.25+ tool and threads the same sanitized Go
  environment through `go version -m`, final build-time verify, and standalone
  verify; strips ambient GOPRIVATE/GONOPROXY/GOENV/GOVCS/toolchain/cache/
  telemetry routes, denies direct VCS and proxy downloads, and points GOMODCACHE
  at the existing selected toolchain module-cache directory. It does not claim
  that this host-owned cache is immutable.
- rejects unknown paths before opening file bytes and applies per-role plus
  aggregate512MiB inventory caps; exact executable path classification leaves
  colliding catalog IDs as regular0444 assets.
- starts each subprocess in a new session; timeout terminates/reaps its process
  group before cleanup. (A kernel task that does not respond to signals remains
  an OS limitation.)

New standard-library test cases cover those environment/cap/name/timeout details.
An initial run failed because old synthetic doubles did not account for the now
explicit Go version and metadata invocations; doubles were updated, not production
logic weakened. Latest **20 tests passed** (unittest EXIT0). Full disposable real
two-arch build had not yet been rerun after these fixes at this checkpoint.

Exact finite group filter subset also landed in `group_membership.go`: bounded
literals/dot/anchors/optional `(?i)` with <=256-byte/eight-piece expressions,
source-matched ordered provider filter/exclude/fallback behavior, and fixed
built-in exclude-type names. Complex regexes, dynamic static/group/provider type
inference, missing provider evidence, health/protocol/resource/constructor
semantics remain unknown. Coverage regression expectations now distinguish
this supported subset from lookahead and provider type-filter unknowns. Worker
and validator still unconditionally issue **no semantic approval**. Child static
validator tests/vet passed; parent updated these expectation fixtures, so a fresh
full constructor-free validator normal/race pass is still required.

Review-fix evidence: `/tmp/5gpn-bundle-reviewed-rebuild-20261222.log` records
actual disposable dual-target build and separate verification EXIT0, with22 files
and42 dirs under selected cached Go1.25.0 and sanitized no-download settings;
no built executable was run. Expanded bundle unit suite20/20 passes.

Final affected-suite rerun after correcting the membership coverage YAML test fixture: configvalidator normal, race and vet EXIT0; constructor-free membership plus receipt/audit writer, API and route selected integration tests EXIT0. Release bundle Python suite EXIT0 (20/20), py_compile, gofmt and git diff --check EXIT0. Logs: `/tmp/5gpn-filter-integrated-final-validator-normal-20261222.log`, `...validator-race...`, `...validator-vet...`, `...writer-coverage-route...`.
