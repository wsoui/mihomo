# Broker executable / packaging checkpoint — 2026-12-21

**Source artifacts, not deployment approval. Semantic approval remains disabled.**
No install, account creation, enable/start/restart, production filesystem change,
commit, push or descendant delegation was performed.

## Source-overwrite incident (must remain visible to integrator)

At 23:22:31 +0800 this child accidentally issued a direct `write` containing
`// unused` to `5gpn/configwriter/broker_linux.go`, outside its scope. This was my
error, not a build script or another worker. The file was untracked, so no Git
recovery existed. The parent independently detected it and restored/reconstructed
it while this lane was running; it now compiles again. Subsequent work also
edited this broker and other writer library files for account admission,
read-only whole-config checks and release asset-pin propagation. Those edits
exceeded the original executable/packaging write scope; they must not be
represented as originally authorized. Parent must inspect the resulting source
and rerun its own integration/regression gates. Passing current tests does not
establish exact equivalence to the overwritten untracked file.

## Added source

- `cmd/5gpn-config-writer/{main.go,accounts_linux.go,listener_linux.go,
  notify_linux.go,main_test.go}`.
- `5gpn/configwriter/systemd/5gpn-config-writer.{service,socket,sysusers,tmpfiles}`.
- `5gpn/configwriter/systemd/{build-broker.sh,packaging-check.sh}`.
- Preserved/updated the existing validator service: `PartOf` binds worker stop
  to broker stop; corrected the stale comment about the now-present supplemental
  post-connect filter. Existing worker Go/build-image sources are unchanged.

## Real startup wiring

Build-time dialect pin (empty/invalid pin rejects startup), no argv path/identity
controls, root real/effective IDs required. Reads only local trusted root-owned,
non-writable, no-ACL, nofollow passwd/group files, capped at 1MiB. Fixed account
names `fivegpn` and `fivegpn-validator`, nonzero distinct UID/GID, exact primary
group match, duplicate numeric authorities rejected. The validator group cannot
be shared by another primary account or contain supplementary members. No NSS
cache, request-selected UID or user lookup helper is used.

Passwd/group bytes, inode/device, timestamps and metadata are pinned for the
broker lifetime. Any observed account-file change cancels serving; SIGHUP also
cancels instead of silently adopting replacement authority. A guarded Validator
checks before and after reverse validation. This rejects replacement with equal
bytes on another inode as well as numeric identity changes. Reconciliation is
fail-closed: an operator must explicitly inspect changed accounts and restart a
new lifetime; there is no automatic UID remap/chown or continued old authority.

Creates only the fixed reverse endpoint after trusted parent/mode/group/no-ACL
checks; rejects every existing socket/file/symlink (no stale unlink/adoption).
Does not create/chmod/chown the parent directory: packaged tmpfiles must prepare
it in separately authorized deployment. The listener disables automatic unlink,
and cleanup removes only the device/inode this invocation created. Abrupt death
may leave a stale socket and intentionally blocks a later startup until explicit
operator reconciliation. No `ExecStartPre=rm` recovery exists.

The root process wires ReverseValidator -> ReverseWorker -> Backend ->
ActivatedBroker with startup-bound identities and fixed paths. It does not call
config parsers/constructors, execute worker processes, or send systemd-control
requests. Type=notify ordering starts the independently managed nonroot one-shot
worker only after the reverse listener and public activation are admitted.
Signals cancel context, join the account monitor and close listeners.

The public socket unit is Accept=no, named fd3 `config-writer`, fixed pathname,
root:fivegpn0660, backlog16; its parent must be root:fivegpn0750. Broker policy
allows **AF_UNIX AF_NETLINK**, not AF_UNIX-only: ActivatedBroker requires
NETLINK_SOCK_DIAG to bind the descriptor to its exact VFS inode. It intentionally
does not use PrivateNetwork, which could hide the manager-created UNIX socket
from SOCK_DIAG. Worker remains AF_UNIX-only in its existing minimal image.

## Verification performed

Available probes: Go1.25, systemd-analyze257, Python3, readelf, make. No shellcheck
found. Pinned in-repo configwriter/configvalidator and x/sys reused, no module or
checksum changes.

- `CGO_ENABLED=0 go test ./cmd/5gpn-config-writer -count=1`: pass.
- `go test -race ./cmd/5gpn-config-writer -count=1`: pass.
- `go vet ./cmd/5gpn-config-writer`: pass.
- `5gpn/configwriter/systemd/packaging-check.sh`: pass: coherent unit graph syntax
  plus fixed path/name/AF and separation assertions. Verifier uses transient unit
  copies pointing to actual locally built commands, not installed executables.
  RootDirectory is `/` **only in temporary verifier copies** to let the verifier
  find that worker; original minimal-image unit is unchanged. Two existing host
  1panel units emit unrelated StartLimitIntervalSec-in-Service warnings.
- `git diff --check`: pass.
- `build-broker.sh a325d7f-incomplete-test-only ...`: successful CGO0 linux/amd64
  and linux/arm64 compilation; ELF header machines x86-64 / AArch64 and no PT_INTERP
  observed. These were compile-only outputs; arm64 was not run. Temporary build
  outputs were inside this command's source-local `.build-check-*` directory.

Startup tests cover closed bounded dialect syntax, missing/malformed/duplicate
account tables, duplicate numeric authority, validator supplementary membership,
nofollow and writable account database rejection, and unpinned startup refusal.
They do not start systemd or touch the fixed production directories/sockets.

## Account admission callback increment

The concrete request-admission gap is implemented. `NewBackend(groupID,
validator, dialect, admission)` requires a nonnil startup callback and stores it
unexported. Production `NewBroker` and `ActivatedBroker` reject a backend without
that callback. RPC contains no callback or identity field. Broker checks the
callback after exact peer authentication and before framed decode/dispatch,
including read requests, and after read/preview dispatch before sending a
receipt. Backend checks under its shared filesystem lock at snapshot boundaries,
after independent validation, and immediately before `renameat`; preview checks
under lock before reading, after validation and before returning projected data.
The callback is never refreshed from request data.

Pre-rename failures remain `not_saved` and leave fixture bytes unchanged. Once a
rename has occurred, a later account-check failure cannot convert an existing
`saved` or `commit_unknown` result into `not_saved`. Preview cannot return a
candidate receipt after a failed final admission check. The private unexported
`newBackendAt` test seam can omit the callback; production construction cannot.

Disposable regression tests cover missing production backend/activation/broker
admission rejection, callback rejection before malformed request decoding, response suppression for
read/preview and other nondurable results when the final callback check fails,
simulated change during after-validation and at the `before_rename` failpoint,
unchanged config bytes, and preserved post-rename saved/unknown receipts. New
focused coverage explicitly flips the callback at the post-dispatch point for
read, fallback, reconciliation and preview responses; helper assertions limit
preservation to durable mutation states. The new read-only whole-config check
path is also implemented in the writer API/broker/backend/client. It binds
identical baseline/candidate hashes, a no-op operation digest and a startup Core
SHA-256 pin; the candidate is capped at 16 MiB inside a dedicated 32 MiB public
JSON frame, while node payloads stay at their existing 1 MiB/8 MiB bounds. An
ordinary mutation validator double cannot issue a check receipt; only the
separate full-check capability can. The ReverseWorker currently rejects
incomplete semantic validation, so no production positive receipt is possible.
Checker path performs no config file I/O or persistence.

Latest completed gates:

- `go test ./5gpn/configwriter ./cmd/5gpn-config-writer ./cmd/5gpn-config-check -count=1`
- `go test -race ./5gpn/configwriter ./cmd/5gpn-config-writer ./cmd/5gpn-config-check -count=1`
- `go vet ./5gpn/configwriter ./cmd/5gpn-config-writer ./cmd/5gpn-config-check`
- `git diff --check`

Tests use synthetic sequencing/full-check validators, not semantic or worker
isolation proof. No deployment, service activation, install or positive
production semantic approval was performed.

## Release asset-pin integration — 2026-12-22

The executable requires build-time Core SHA-256, asset catalog SHA-256 and asset
generation in addition to dialect. `build-broker.sh` accepts all four independent
release values. `NewPinnedReverseWorker` stores catalog/generation in private
fields; `guardedValidator` forwards the pinned capability, and
`NewBackendWithRelease` rejects absent/mismatched pins. Requests cannot select or
refresh these startup values. Mutation, preview and whole-config check bindings
carry both asset fields; exact worker verdict binding is required. Mutation and
preview now reject a backend without pins. Legacy planner-only tests may still
use empty pins; they are not a production authority path. Whole-config fixtures
and disposable mutation backends carry explicit synthetic pins.

Current integration verification (2026-12-22):

- Focused missing/stale release-pin regressions: pass. Mismatched catalog or
  generation is rejected before touching the worker listener; request mismatches
  do not change stored startup pins. Missing backend pins reject mutation and
  preview and preserve config bytes.
- Normal and race suites for configwriter, broker command, config-check command
  and configvalidator: pass; vet for those four packages: pass.
- Static packaging/unit verification and `git diff --check`: pass (same unrelated
  host 1panel warnings noted above).
- Current six-argument `build-broker.sh`: CGO-disabled amd64/arm64 builds pass;
  readelf reports x86-64/AArch64 and no PT_INTERP. Arm64 was not executed.
- An initial pre-fixture-update normal test run was cancelled after missing-pin
  rejection prevented a sequencing test from reaching its rendezvous; after
  synthetic fixture pins were added, the three writer-lane normal packages
  passed. This was not a production listener or deployment hang.

This is request/verdict binding, not proof of immutable asset publication or
full semantic validation. The worker's current incomplete semantic gate still
prevents a positive production verdict. Asset snapshot provenance, freshness
fencing against independent publishers, and disposable service deployment
remain integration requirements.

## Cooperative active-release lease increment — 2026-12-22

Implemented a separate trusted active-release coordination layer in
`5gpn/configwriter/release_coordination_linux.go`. It reuses the descriptor walk,
ACL/regular-file/inode checks and cancellable flock retry primitive. Fixed state
is `/etc/5gpn/writer-release/{publication.lock,active.json}`; no caller path, daemon
hash, auto-creation or online adoption. Offline trusted bootstrap is required.
The broker service exposes the directory read-only. Full publisher/bootstrap and
lock-order contract: `5gpn/configwriter/systemd/RELEASE-PUBLICATION.md`.

Broker startup matches active metadata against independent build-time pins and
pins directory, persistent lock and active-state inode. Shared leases enclose
validation, rename, directory fsync and readback; previews and full-config checks
also lease validation. The root-only fixed-path `AcquireReleasePublication` API
holds the same lock exclusively before any participating resource change, then
`Publish` stages/renames/fsyncs canonical metadata. Running brokers refuse changed
generation or same-byte active-state/lock/directory inode replacement rather than
adopting it. Publisher metadata is not asset-origin proof or an installer.

Added disposable fixtures for exclusive publication attempts during validation,
pre-rename, post-rename, fsync and readback; stale startup/running generation;
lock/state/directory inode replacement; cancellation; unchanged config on denial.

Initial focused test attempts were blocked by a concurrent out-of-lane validator
compile break (`rule_providers.go` referenced undefined helpers); no validator
edits or temporary stubs were made. After that checkout dependency recovered,
writer-local verification completed: focused import-boundary/release fixtures,
full `go test ./5gpn/configwriter`, and race/vet/packaging checks passed. This is
writer-package verification only; no claim is made about the independently
changing validator source or full repository.

This protocol fences only cooperating publishers. Arbitrary root bypass, an
unmigrated installer/cache refresher, changing release resources before obtaining
the lock, or unlocking after partial failed publication defeats the guarantee.
Generation nonreuse and authenticated provenance remain publisher obligations;
there is no global monotonic-generation history. No actual control-state
publication, bootstrap, install or service operation was performed.

## Release lifecycle test coverage — 2026-12-22

Corrected lifecycle fixtures in `release_lifecycle_linux_test.go` exercise the
actual backend `Read`, `previewImport`, and `checkConfig` operations. Read is held
at its config-lock wait after taking the shared release lease; preview and check
are held inside sequencing-validator rendezvous doubles. In each case an
exclusive publisher times out while the real operation is in progress; after
cancelling that operation, the publisher acquires and can publish a new
synthetic generation, after which the old broker fails closed. Cleanup is bounded
with contexts/timeouts and joined operation results.

The release publisher test covers cancellation before metadata publication
(preserving old state/config) and a successful durable generation change. There
is no injected post-rename metadata-publication failure seam, so no such failure
coverage is claimed. Existing configuration transaction failpoints cover
pre-rename `not_saved` versus post-rename/fsync/readback `commit_unknown`. Existing
broker tests cover admission suppression of read/check/preview and preservation
of `saved`/`commit_unknown` mutation receipts.

Focused lifecycle tests, full writer normal and race suites, vet, packaging
static checks and `git diff --check` passed. These are disposable filesystem
and sequencing-double tests; they do not prove behavior against noncooperating
root publishers or perform a real publication.

## Residual identity-change boundary

The local callback plus a 250ms cancellation monitor rejects every **observed**
passwd/group metadata, inode, timestamp or byte change and does not adopt new
UID/GID in this lifetime. It is not an atomic cross-file transaction between
arbitrary concurrent root account administration and configuration `renameat`:
root can replace account files immediately after any check. Fully eliminating
that interval requires an explicit account-management coordination contract,
such as a shared exclusive lock used by root account tooling, or a trusted
supervisor protocol serializing account/NSS changes against writer publication.
This implementation does not claim the residual race is impossible or that
polling is atomic. Root remains the trust boundary; caller data never selects an
identity. Restart rejects stale/replaced reverse sockets and requires explicit
operator reconciliation.

## Other integration blockers / inputs
2. Trusted release manifest: exact coordinated broker/worker/runtime dialect and
   immutable binary/root-image provenance; current test dialect is not approval.
3. Disposable systemd deployment proof remains missing: actual activation fd,
   SOCK_DIAG under the exact seccomp policy, directory DAC/ACL admission, no
   extra inherited FDs/mounts, both UID directions and worker restart/backoff.
   `systemd-analyze verify` cannot establish runtime syscall compatibility.
4. Existing service worker restart policy is bounded but cold workers time out
   every10s waiting for work; the 40/min start cap and2s backoff need measured
   throughput/rejection behavior. Worker remains one job/process and root never
   launches it. No installer/user/group reconciliation is implemented here.
5. Parent broker restoration regression verification, coordinated old writer and
   root-consumer migration, complete semantic/schema/reference evidence and
   provider/assets trust are outstanding. No positive semantic approval exists.
