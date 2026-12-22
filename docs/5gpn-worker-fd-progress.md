# Worker inherited-FD admission — 2026-12-22

## Implemented boundary

`5gpn/configvalidator/sandbox_fd_linux.go` adds fail-closed descriptor admission,
not descriptor cleanup. Unknown authority is rejected and left open for process
exit; only the census's own descriptor is closed by the census.

- `VerifySandbox` calls the early gate first, including when invoked by
  `LoadFixedImageAssets`, so inherited authority is rejected before fixed asset
  preload. All pre-existing identity, group, capability, no-new-privileges,
  seccomp, mount and image-marker checks remain.
- Only the reviewed **CGO_ENABLED=0 Go 1.25.0 Linux amd64/arm64** worker ABI is
  admitted. `internal/poll.IsPollDescriptor` is the Go 1.25.0 explicitly
  linkname-exported identity predicate, not a guessed FD number or an inode-name
  heuristic. Toolchain/runtime changes require re-review; this is intentionally
  not a portable runtime-discovery mechanism.
- `/proc/self/fd` is enumerated with one still-open CLOEXEC directory descriptor,
  bounded to 64 entries and 64 KiB of directory bytes. Only that exact directory
  FD is excluded. There is no RLIMIT scan, broad procfs/directory exception, or
  blanket close. Every enumerated FD must survive `fstat` and `F_GETFL`;
  inspection errors reject admission.
- FDs 0/1/2 must each be a character device with `rdev=makedev(1,3)` and must not
  be `O_PATH`. Extra null descriptors are not admitted. Every non-stdio FD must
  be CLOEXEC. The only runtime exemption is the actual runtime eventpoll/eventfd
  pair, with exact procfs link labels, eventfd NONBLOCK, no duplicates/partial
  pair; the early gate allows the pair to be absent before initialization.
- Both exported production worker entrypoints enable a final gate after the
  authenticated dial, deadline and cancellation setup, immediately before seal
  and before even the input frame header. The exact live `*net.UnixConn` is held
  via `SyscallConn().Control` during inspection/census; no `File()` duplicate or
  stale numeric-FD handoff is used. Its FD must be a socket, AF_UNIX,
  SOCK_STREAM, connected to the fixed `ReverseSocket`, with kernel peer UID 0.
  Only this exact socket is allowed, and the initialized runtime pair is required.
  No exported path/UID/FD admission knobs were added.

## Tests and explicit distinction

New disposable subprocess tests use `/dev/null` for all three standard streams
and exit status only, never output pipes. They cover clean and forced-runtime-
poller admission; real inherited writable/read-only files; CLOEXEC files,
directories, extra null, pipe, socketpair; raw CLOEXEC/non-CLOEXEC eventpoll and
eventfd lookalikes alongside the actual runtime pair; a non-CLOEXEC actual
runtime descriptor; excessive descriptors; file/pipe/socket/zero/O_PATH/missing
stdio. Rejection checks that the tested unexpected descriptor remains open.
Hostile-stdio setup closes its extra source descriptor, so rejection is not
accidentally proved only by a leftover fixture FD.

Live-connection tests cover the exact authenticated stream, wrong peer path/UID,
closed/nil connections and an additional same-UID stream. The production final
wrapper rejects a disposable non-fixed endpoint; a production-transport-path
negative test checks this happens before input even without enabling the seal.
A pure-Go subprocess combines parameterized **test-only endpoint admission**,
actual syscall seal, framed input, pure semantic validation and a negative reply.
It does not exercise runtime adapter/config/provider/credential constructors and
cannot produce semantic approval.

Existing internal transport/seal helpers retain their deliberately bypassed
production admission behavior. The distinction is now explicit in the transport
call graph/comments: exported entrypoints select production final enforcement;
legacy sealed transport tests select the internal bypass. These tests are not
claims that the full production mount/identity/image gates passed.

## Verification and limits

Using `go version go1.25.0 linux/amd64`, all affected suites passed:

- `go test ./5gpn/configvalidator ./5gpn/configvalidator/wire ./cmd/5gpn-config-validator`
  — exit 0 (validator 0.912s).
- Same packages with `go test -race` — exit 0 (validator 45.265s); the pinned
  pure-Go production wrappers reject the cgo/race ABI, while internal census and
  exact-connection checks still run in disposable race helpers. Static-only
  sealed execution is explicitly skipped, not represented as race evidence.
- `go vet` on the same packages — exit 0.
- `CGO_ENABLED=0 go test` on the same packages — exit 0 (validator 1.019s),
  including the actual FD-plus-seal semantic-decline subprocess and the existing
  supplemental seccomp and deliberately admission-bypassed sealed transport tests.
- Static FD admission/live-connection/static-restriction tests passed five
  consecutive runs (`CGO_ENABLED=0 go test ... -run 'TestWorkerFD(Admission|LiveConnection|StaticRestriction)$' -count=5`, 0.469s).
- `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c` compiled the validator tests
  successfully; this is compile-only, not arm64 execution evidence.
- Scoped `git diff --check` passed (these files are untracked in the inherited
  worktree, so the diff check alone does not cover their contents; gofmt and
  compilation cover the new Go files). Worker `go list -deps` inspection found
  no runtime adapter/config/provider/credential-constructor dependency added.

No services, accounts, permissions, production paths, image/package assets,
semantic/group behavior, commits, pushes or resets were changed.

An initial diagnostic run correctly rejected two non-CLOEXEC socket descriptors
inherited from the exec-tool harness. Test commands subsequently closed only
those harness FDs (shell `3>&- 4>&-`) before launching `go`; production code and
helper admission were not weakened to ignore them. Helpers still deliberately
receive/construct rejected fixture authority in their negative cases. Expected
failure diagnostics were caught and reported as ordinary text with outer exit 0.

Remaining limits: procfs and the already-trusted pre-input one-shot worker are
assumed trustworthy; there is no claim of an atomic FD-table snapshot against
arbitrary concurrent trusted-code opens. The live connection is protected from
close/reuse for the final census. Full production systemd/image/mount/UID/cap
admission, production endpoint positive admission, arm64 execution and deployment
remain unproven here. The supplemental filter still permits `recvmsg`; this
admission census is not a general post-admission SCM_RIGHTS defense. Current
framing uses ordinary stream reads without ancillary-data handling, and the
fixed authenticated root peer remains trusted. Existing semantic decline and
fixed executable exit behavior (78 on preload rejection, 1 on serve failure)
remain unchanged.


## Independent review follow-up — 2026-12-22

Independent scoped review found no high/medium production correctness or
authority-bypass defect. Test-only follow-up now asserts the supported ABI in
both directions: Go 1.25.0 on amd64/arm64 with cgo disabled must admit the ABI,
not silently become an always-reject build. The extra same-UID connection is
retained through inspection using `runtime.KeepAlive`, preventing fixture
finalization from removing the authority under test. The many-descriptor test
now explicitly documents that it proves excess-authority rejection, not direct
coverage of enumeration count/byte bounds.

Parent-owned hostile stdio tests additionally use writable stdout/stderr
sentinels checked byte-for-byte afterward, and retain the peer of an inherited
stdout socket to verify no bytes were sent. These supplement, not replace, the
read-only/type-rejection fixtures. Production FD admission was not relaxed.
Targeted concurrent connection-close, partial-runtime-pair and actual runtime
eventfd NONBLOCK-mutation branches remain source-reviewed coverage limits;
fixed-endpoint positive production admission and arm64 execution still need the
authorized deployment-equivalent environment. Final integrated results are
recorded in `5gpn-writer-parent-verification.md` when the parent checks finish.
