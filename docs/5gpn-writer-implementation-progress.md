# Writer recovery checkpoint

2026-12-21: Existing staged/unstaged planning files preserved. Installer source confirmed at `/root/.openclaw/workspace/tmp/5gpn-review-evidence-20261220/installer-release-bundle`; it is available, not missing.

The interrupted validator skeleton must NOT authorize writes: it only checked names/types and incorrectly rejected legacy virtual-network leaves even when unchanged. Its blanket approval has been removed and existing-leaf rejection removed. Semantic schema/reference validation is still incomplete and explicitly fails closed. No transport/sandbox/transaction/API/CLI/installer integration has yet been implemented. No services installed, production access, commits or pushes performed.

Recovery baseline: `go test ./5gpn/configvalidator ./5gpn/configwriter` passed; validator currently has no tests, so this is compilation plus existing planner tests, NOT isolation or semantic proof.

## Real transaction increment (subsequent checkpoint)

Implemented `5gpn/configwriter/transaction_linux.go`: fixed production config path; trusted root/no-follow descriptor walk and ACL rejection; root:expected-group0640 regular single-link file checks; descriptor-relative shared flock, cancellable lock wait, post-lock CAS; independently supplied validator call while locked; exact inert delta recheck; exclusive random backup/candidate staging, write/chown/chmod/fsync/readback; bounded verified backup retention; final directory/inode/lock/content recheck; atomic rename, directory fsync and readback. Post-rename interruption is `commit_unknown` with baseline/candidate hashes and no automatic rollback. Backend deliberately remains unconnected to production callers. `Plan.Commit` remains inert because no independently isolated validator or coordinated old writer migration exists yet.

Actual disposable root-owned checkout filesystem tests in `transaction_linux_test.go` passed, including all 19 stage failpoints, backup preservation, concurrent independent Backend instances (one CAS winner), lock-held validation/cancellation, symlinks/hardlinks/FIFO/owner/mode/ACL rejection, ancestor/lock/candidate/target replacement, backup retention and hostile prefix protection. Test validators are sequencing doubles, NOT isolation/semantic proof. Tests use checkout-local temp trees, not production.

`go test -race ./5gpn/configwriter ./5gpn/configvalidator/... -count=1` and `go vet ./5gpn/configwriter ./5gpn/configvalidator/...` passed. The validator now has a fail-closed regression test; the prior “no tests” statement describes the earlier checkpoint only.

Added `5gpn/configvalidator/wire/frame.go` for bounded strict JSON framing (duplicate/unknown controls and trailing frames rejected); transport and wire tests remain next. Semantic validator still cannot approve; no API, CLI, installer or service enabled.

## Transport and packaging checkpoint

Added actual reverse Unix transport, strict length-prefixed closed JSON framing, SO_PEERCRED identity checks and cancellation deadlines in `5gpn/configvalidator/{transport_linux.go,wire/*}`. Cross-UID test copies the synthetic test binary into a disposable temp directory, drops to UID/GID65534 with cleared groups, verifies the child sees root and root sees UID65534; wrong UID is rejected. Actual socket exchange returns rejection from the incomplete semantic worker. These tests are NOT mount/seccomp isolation claims. Kernel sandbox admission checks fail closed in ordinary test processes. Fixed one-shot worker command and inert minimal-image builder/service unit added; none installed. Service policy still needs post-exec exec/write denial and disposable systemd isolation validation before enablement.

Race run exposed a first-use lock publication race (another opener could see initial0600 metadata). Fixed using fully initialized exclusive random inode + `renameat2(RENAME_NOREPLACE)` publication. Stress `go test -race ./5gpn/configwriter -run FilesystemConcurrent -count=15` passed, then full targeted race suite and vet passed.

## Post-connect filter checkpoint

Diagnosed legitimate runtime SIGSYS using ptrace of a disposable synthetic test executable: cgo uses clone3; pure Go amd64 adds CLONE_SETTLS in assembly. The supplemental filter now requires a non-cgo build, permits only the exact architecture-specific Go thread flags, and retains fatal clone3/process creation denial. Removed the speculative rseq and arch_prctl permissions. Anonymous VMA naming is limited to PR_SET_VMA/PR_SET_VMA_ANON_NAME. No blanket prctl permission.

CGO_ENABLED=0 filter subprocess tests passed three repetitions (threads, allocations, GC, YAML and JSON; forbidden open/socket/exec/process-clone/credential changes and other-thread open die with SIGSYS). Full static targeted validator/wire/writer tests passed; targeted race suite and vet passed, with the cgo race build verifying admission rejection rather than exercising a sealed cgo runtime. Linux amd64/arm64 static test binaries cross-compiled; arm64 execution is NOT proven. These are supplemental-filter tests, not production mount/FD/systemd isolation evidence.

Remaining: sealed real transport/deadlines/cancellation tests, descriptor and mount admission review, complete semantic/schema/reference validation, broker activation/client and API/CLI/installer integration. Semantic approval remains disabled; no service enabled, production changes, commits or pushes.

Sealed actual Unix transport subprocess tests now pass for a bound request with fail-closed semantic rejection, malformed framing, and a stalled peer cancelled at its context deadline. These bypass production namespace admission deliberately and do not establish mount/credential isolation. Re-ran full static targeted tests, targeted race tests (sealed cgo cases skipped by design), and vet successfully.

## Bounded broker/backend integration checkpoint

Added unactivated `broker_linux.go`: one strict framed operation envelope, exact SO_PEERCRED UID, non-root production peer admission, serialized one-shot requests, bounded context/deadlines with joined cancellation callbacks, operation-specific field checks, and direct delegation to startup-bound Backend.Mutate. Responses retain transaction state even if reply transmission fails; errors do not expose raw backend details. No socket creation/activation or public client has been added: trusted listener directory/socket admission remains outstanding. The fixed endpoint constant alone is NOT an endpoint security proof.

Disposable checkout filesystem/socket tests cover actual successful mutation (sequencing-only validator double), wrong peer rejection, unknown/mixed operation fields, accept deadline, cancellation and concurrent-use rejection. Root acceptance exists only through a private test seam; production constructor rejects UID0. No semantic approval or isolation claim.

Exact verification passed:
- `go test ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator`
- `go test -race ./5gpn/configwriter/... ./5gpn/configvalidator/... -count=1`
- After adding union/cancellation tests: `go test -race ./5gpn/configwriter -run Broker -count=1`
- `go vet ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator`

Remaining includes trusted activation/listener admission, public client and uncertain-response recovery, cross-UID broker tests, semantic validator completion, and API/CLI/installer migration. No installation, service activation, commit or push.

## Fixed listener activation, public client, and cross-UID checkpoint

Aligned public socket with ADR `/run/5gpn/config-writer.sock` (the earlier temporary constant was wrong) and request frame cap with ADR 8MiB to accommodate base64-encoded 1MiB payloads. Broker startup fields are now private. NewBroker requires fixed endpoint admission; ActivatedBroker consumes exactly addressed/named systemd fd3 with LISTEN_PID=current process, LISTEN_FDS=1, LISTEN_FDNAMES=config-writer. Checks root/no-follow/non-writable/no-ACL ancestors, exact root:startup-group0750 parent and root:startup-group0660 single-link socket, AF_UNIX stream/listening descriptor, exact getsockname, plus kernel Unix diagnostic VFS inode/device binding and final stable dentry recheck. Uses already-pinned mdlayher/netlink (no go.mod/go.sum change); missing diagnostic support fails closed. Close never unlinks the systemd-owned endpoint. No socket/service created or activated in production.

A pathname-only `/proc/net/unix` approach was replaced during implementation by exact NETLINK_SOCK_DIAG VFS binding: getsockname or unique pathname alone cannot reject renamed decoy socket inodes. Tests now cover stale/unlinked/rebound listeners and renamed decoys. Exact kernel dev_t encoding is 12-bit-major/20-bit-minor in unix_diag_vfs, independently exercised against this kernel's real filesystem.

Added public MutateViaBroker: fixed endpoint, root SO_PEERCRED before transmission, bounded I/O and joined cancellation, no retry/direct-write fallback. Before sending, failures are not_saved. After transmission begins, lost/malformed/stalled/invalid responses are conservatively commit_unknown. Successful and uncertain receipts must bind the caller's baseline revision and preserve state/digests. No claim that revision reconciliation/read endpoints already exist. Invalid application responses cannot become saved.

Real tests: inherited fd3 subprocess accepts valid metadata and rejects extra fd count/name/pipe; exact listener metadata and inode binding; root broker + UID/GID65534 client with supplementary groups cleared exercises actual Backend mutation, semantic-double rejection, post-rename commit_unknown and wrong-UID denial. Cross-UID socket lives in disposable /tmp and deliberately bypasses production admission; separate admission tests live under trusted checkout. Positive validators are sequencing doubles only. Lost reply after actual durable publication yields client commit_unknown while broker retains Saved. Activation test helper cleanup bug fixed; earlier synthetic fixture remnants preserved outside checkout at `/root/5gpn-activation-test-remnants-rmm2sh3h` rather than deleting prior work.

Exact final gates passed:
- `CGO_ENABLED=0 go test ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator -count=1`
- `go test -race ./5gpn/configwriter/... ./5gpn/configvalidator/... -count=1`
- `go vet ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator`
- `git diff --check`
- `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o /tmp/5gpn-writer-arm64.test ./5gpn/configwriter`
- `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o /tmp/5gpn-writer-amd64.test ./5gpn/configwriter`

Remaining engineering: complete semantic validator and operation binding integration, namespace/FD/systemd sandbox evidence, broker executable/account reconciliation/activation packaging, protocol version/request IDs and queue/rate budgets, read/reconciliation client/projections, public API/CLI/installer migration and end-to-end compatibility. Activation tests are not service-manager deployment proof; arm64 is compile-only. Original full task remains open. No install/service activation/commit/push/production mutation.

## Independent semantic proof increment

Added `configvalidator/operation.go` and `references.go`, both pure worker code
with no adapter, provider, constructor, filesystem, network, or credential
access. The worker now independently hashes and decodes the exact operation
bytes, rejects unknown/duplicate/case-variant control fields, bounds operation
payloads, proves the typed import/update/delete/fallback delta against baseline
and candidate syntax, retains opaque YAML, rejects reserved/new legacy leaf
imports, and checks static proxy/group/dialer/rule-provider/sub-rule references
and dependency cycles with bounded iterative graphs. Provider membership and
protocol-specific option semantics are not guessed.

`configwriter/gate.go` now passes exact operation bytes to the validator, and
`validator_linux.go` adapts the authenticated reverse transport while requiring
the full pinned verdict scope. Positive/negative semantic corpus tests cover
valid operations, mixed fields, duplicate controls, reserved/provider-only
fallbacks, missing references, cycles, legacy leaves, opaque data, and every
binding byte family. These tests prove independent syntax/reference behavior,
not complete dialect semantics.

Evidence:

- `go test ./5gpn/configvalidator ./5gpn/configwriter -count=1` passed.
- `go test -race ./5gpn/configwriter/... ./5gpn/configvalidator/... -count=1`
  passed after the protocol test deadline was corrected to match the 10s broker
  bound; the earlier failure was a 2s test-helper timeout under race, not a
  frame overflow.

Approval remains fail-closed: complete pure schemas for every supported proxy
option, rule grammar/payload validation, provider catalog evidence, URI/base64
normalization compatibility, and production sealed-worker/deployment proof are
still required. No semantic approval, service activation, install, commit,
push, or production mutation was performed.


## Nested rule reference and pure payload increment

Extended independent worker validation in `configvalidator/rules.go` and
`rule_payload.go`. Nested AND/OR/NOT and SUB-RULE conditions now receive bounded,
iterative traversal, including nested RULE-SET provider-reference checks,
unsupported rule rejection, required payloads, wrapper cardinality, balanced
parentheses, global rule-node/depth budgets and cancellation. SUB-RULE graph
cycle traversal now also checks cancellation. Runtime-forbidden nested
MATCH/SUB-RULE conditions are rejected.

Compatibility follows the pinned parser rather than inventing a stricter
language: comma-bearing regex payloads, ASCII-space trimming, permissive
AND/OR child-range extraction, ignored parameters and uint64-to-width range
casts remain unchanged. Self-contained payload checks cover IP prefixes and
suffixes, network, port/UID/DSCP ranges, inbound type/name/user/rematch lists and
regex compilation using the existing pinned `regexp2` library. No adapter,
provider, runtime rule constructor, geodata initialization, file read or DNS
resolution is introduced. `go list -deps ./5gpn/configvalidator` reports only
configvalidator and its wire package as mihomo dependencies.

New positive/negative corpus covers nested missing providers, malformed logic,
forbidden nested targets, unsupported types, regex lookaround/backreferences,
invalid regex/prefix/ranges, legacy range conversion behavior, budgets and
cancellation. Static supplemental-filter runtime test also exercises actual
regex compilation and nested references after opens/sockets/exec are denied;
this is NOT production namespace/systemd isolation evidence.

Approval is still disabled. Protocol/transport/certificate option equivalence,
trusted geodata/provider asset availability, independent provider membership,
URI/base64 normalization and production sandbox/deployment proof remain open.
This increment does not certify those gaps or enable any production writer.

Exact verification for this increment passed:

- `CGO_ENABLED=0 go test ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator -count=1`
- `go test -race ./5gpn/configwriter/... ./5gpn/configvalidator/... -count=1`
  (writer 23.620s, validator 7.226s, wire 2.395s).
- `go vet ./5gpn/configwriter/... ./5gpn/configvalidator/... ./cmd/5gpn-config-validator`
- `git diff --check`

No installation, service activation, delegation, commit, push or production
mutation. Existing staged/unstaged/untracked checkout work remains preserved.


## Protocol and transport option compatibility increment

Added independent, type-only option mirrors in `5gpn/configvalidator/options_schema.go`
for all currently allowed static import types (`ss`, `ssr`, `socks5`, `http`,
`vmess`, `vless`, `snell`, `trojan`, `hysteria`, `hysteria2`, `tuic`,
`shadowquic`, `gost-relay`, `ssh`, `mieru`, `anytls`, `sudoku`, `masque`, and
`trusttunnel`), including nested transport option structs. A source-parity test
compares field names, proxy tags, and types against the pinned outbound files.
The worker uses the existing pure `common/structure` weak decoder, preserving
required fields, optional fields, case-insensitive key matching, underscore
replacement, weak scalar conversion, nested maps/slices and opaque source YAML.
It never imports adapter constructors or runtime option types.

Added pure constructor-equivalent checks for the portions that can be proved
without I/O or runtime initialization: certificate pin shape, VMess cipher
selection, VLESS flow shape, ECH base64 syntax, REALITY public key/short ID
shape, ShadowTLS/JLS security-mode exclusivity and TLS requirements, Snell
version/UDP compatibility, GOST endpoint bounds, SS false `proxy-protocol`
default, and enabled mux protocol selection. Errors redact option contents.
Remaining constructor semantics such as cipher availability, UUID/key
cryptographic parsing, certificate/key loading, Restls script behavior,
TLSMirror, provider assets, geodata and network-dependent protocols stay
fail-closed and are explicitly not certified.

Added `NormalizeSimpleURIImport`, a pure bounded normalizer for the supported
HTTP/HTTPS/SOCKS URI subset and standard/raw Base64 subscription envelopes. It
preserves the importer’s credential split behavior, name defaults, HTTPS TLS
flag and explicit `proxy-protocol: false`; unsupported URI protocols and
partial subscriptions fail closed. Differential source parity tests compare the
simple URI conversion branch against `common/convert`, including Base64 forms,
IPv6, escaped credentials, duplicate names and malformed lines. This function
is a normalization utility only; original URI provenance is not claimed.

Static post-connect filter coverage now executes nested rules and URI
normalization after forbidden opens, sockets, exec and credential changes are
blocked. These tests remain supplemental filter evidence, not production
namespace/systemd proof. Approval remains disabled because complete constructor
semantics, trusted provider/geodata catalogs, URI coverage outside the supported
subset, certificate/key equivalence, and deployment proof remain outstanding.


## Inline credential parsing and typed-scope correction increment

Replaced the untested generic credential-tree draft with typed-schema validation
in `5gpn/configvalidator/credentials.go`. It now consumes the same weak-decoded
values as runtime option decoding (case/underscore aliases and weak scalar
conversion included), never recursively interprets opaque fields, and never
opens credential paths or invokes runtime TLS/SSH/proxy constructors.

- Established `crypto/tls.X509KeyPair` performs inline PEM parsing and functional
  keypair correspondence checks. Successful parsing is not chain, expiration,
  hostname or trust verification. Inactive TLS options remain uninterpreted.
- The pinned CA loader falls back to paths after *every* failed inline parse,
  including malformed PEM and mixed inline/path input. These cases now produce
  only protocol/field evidence metadata, never paths/secrets; changed-node
  validation rejects them with `independent credential asset evidence unavailable`.
  No trusted asset catalog or file-reference approval is invented.
- SSH uses the pinned `PRIVATE KEY` inline marker and established SSH private-key,
  passphrase and authorized-host-key parsers. OpenSSH bcrypt rounds are bounded
  at 32 before library parsing to avoid an unbounded caller-selected work factor.
  Larger values remain unsupported validation inputs, not weaker rewritten keys.
- MASQUE parses standard-base64 SEC1 client and PKIX ECDSA remote key structures
  with established X.509 APIs. These keys are not mistaken for paths, and the
  remote endpoint public key is not incorrectly required to match the client key.
- Covers Hysteria2 realm credentials and VLESS XHTTP download credential
  inheritance independently. This is selected credential checking, not full
  transport-mode/constructor equivalence.
- Preserves arbitrary-string, empty, canonical and alternate UUID values accepted
  by the pinned UUIDMap behavior; tests also preserve weak numeric conversion.
- Added pure pinned Hysteria auth-base64 and Hysteria2 obfuscation name/password
  admission checks without constructing a cipher, dialer, provider or transport.

Tests cover TLS matching/mismatch/malformed/mixed/path values; expired synthetic
self-signed inline success (no trust claims); encrypted/unencrypted SSH keys,
wrong passphrase and unsupported KDF work factor; SSH host keys; MASQUE wrong
encoding/structure/type; opaque preservation; decoder aliases; nested inheritance;
and cancellation. Supplemental static syscall-filter tests perform real inline
TLS and SSH parsing and unresolved path classification after new opens/sockets/
exec are denied. Fixtures are synthetic in-memory credentials, not copied secrets.

Verification:

- Before the last Hysteria-only checks, full static writer/validator/command tests,
  vet and diff checks passed; full race passed (writer 23.896s, validator 12.605s,
  wire 2.361s).
- Final validator-owned static tests and command compilation passed:
  `CGO_ENABLED=0 go test ./5gpn/configvalidator/... ./cmd/5gpn-config-validator -count=1`
  (validator 0.766s, wire 0.073s).
- Final validator-owned race tests passed in the combined run (validator 12.556s,
  wire 2.369s); `go vet ./5gpn/configvalidator/... ./cmd/5gpn-config-validator`
  and `git diff --check` passed.
- **Concurrent writer-scope blocker:** final combined static/race reruns failed
  before writer compilation because `5gpn/configwriter/broker_linux.go` had been
  independently replaced with exactly the 9-byte text `// unused`, no package
  declaration (mtime 2026-12-21 23:22:31 +0800). This lane did not write that file
  and did not restore or overwrite potentially active parent/other-worker work.
  It requires coordination/restoration by the owning lane, then combined reruns.
- Dependency inspection still reports only `configvalidator`, its `wire`, and
  the pure `common/structure` package within mihomo; no adapter dependency added.

Approval remains disabled. Complete cipher/plugin/protocol/transport equivalence,
trusted credential/provider/geodata evidence, broader URI normalization/provenance,
and production sandbox/deployment proof remain outstanding. No installation,
activation, delegation, commit, push or production mutation was performed here.


## Trusted read-only asset evidence verifier increment

Added a bounded, pure trusted-asset evidence API in
`5gpn/configvalidator/assets.go` and `assets_geodata.go`. It is deliberately not
connected to the daemon wire request or semantic `Validate` approval path.
`LoadPinnedAssetSnapshot` takes already-admitted manifest/blob bytes, performs
no path access, provider/rule/adapter initialization, DNS, network, or mutation,
and requires an independently pinned manifest SHA-256. It parses only:

- static file/HTTP proxy provider caches in the existing plain `proxies:` YAML
  format; validates unique bounded names and pinned static leaf type labels,
  while rejecting caller-selected provider transformations/decryption/parser
  features, dialer dependencies, duplicates, groups, builtins and aliases;
- pinned Mihomo standard GeoSite/GeoIP protobuf list bytes via the existing
  `google.golang.org/protobuf/encoding/protowire` package; enforces bounded wire
  structure and selector presence without initializing runtime matchers. GeoSite
  attributes, ASN/MMDB, unknown/unsupported formats are fail-closed. CIDRs and
  names receive bounded format checks only, not full runtime matching equivalence.

`VerifyAssetEvidence` requires exact baseline hash, candidate/operation hashes,
policy/dialect, complete unchanged provider declaration maps, declaration digest
parity, immutable per-asset digests, independently supplied catalog digest and
release generation, and a short trusted validity interval. It produces a
non-serializable, exact-transaction `VerifiedAssets` partial proof. Only its
`CheckTransaction` seam can use provider-only fallback membership or known
GeoSite/GeoIP selector availability. `CheckTransaction` rechecks a current
independent catalog expectation; it cannot approve or emit a semantic Verdict.
The ordinary operation/reference checker still fails closed without this proof.
`Validate` is unchanged and continues to return no approval.

Required production handoff, intentionally **not implemented here**:

1. A separate trusted release/bootstrap owner must build and freeze the catalog
   manifest and exact assets in the same pinned build/dialect package. Asset
   digest/self-consistency alone is not origin authentication: the manifest
   digest/generation must be pinned in broker/service-manager-controlled,
   root-owned release metadata, outside daemon-writable configuration or IPC.
2. Systemd or an equivalent trusted launcher must expose only fixed allowlisted
   read-only package assets/FDs and that independent digest/generation. The
   worker must load them once before candidate processing and before the final
   syscall seal; it must never accept asset paths, asset bytes, manifest hashes
   or a generation claimed in daemon-controlled Request JSON.
3. The authenticated root broker must bind the fixed baseline and catalog
   generation/digest into each exact transaction supplied to the one-shot worker,
   and independently confirm the same current generation/digest before commit.
   Catalog rotation/reload invalidates old `VerifiedAssets`; release/restart
   ordering and bounded lifetime must prevent a between-check-and-commit race.
   The current `Request`/broker protocol has no such handoff or freshness fence.
4. Bootstrap provenance must establish that each provider snapshot corresponds
   to the exact pre-existing runtime provider cache for its exact declaration
   and baseline/revision—not merely a sibling file with a matching digest. The
   runtime may have asynchronously refreshed or transformed a cache. The broker
   may not solve this with provider constructors or by trusting daemon assertions.
   If this provenance cannot be independently established, omit that provider
   entry and keep provider-only fallback unavailable.
5. Ship/validate a static-package input mechanism and versioned handoff binding;
   only then consider wiring this partial proof into semantic validation. Full
   proxy protocol constructor equivalence, rules/provider schema, rule provider
   content format coverage, MMDB/ASN availability, deployment isolation and all
   other listed gaps remain separate gates.

Regression coverage verifies provider-only fallback against a pinned existing
cache; unchanged provider declarations; baseline/candidate/operation/policy/
dialect/catalog/generation/expiry fences; missing, stale, duplicate, transformed
and ambiguous asset evidence; nested geodata selectors; malformed protobufs,
unsupported attribute/ASN cases and cancellation. Tests also affirm ordinary
`Validate` cannot turn this asset proof into approval.

Verification on the final source state:

- `go test ./5gpn/configvalidator/... ./cmd/5gpn-config-validator -count=1`
  passed (validator 0.535s, wire 0.067s; command has no test files).
- `go test -race ./5gpn/configvalidator/... -count=1` passed (validator 12.798s,
  wire 2.355s).
- `CGO_ENABLED=0 go test ./5gpn/configvalidator/... ./cmd/5gpn-config-validator -count=1`
  passed (validator 0.816s, wire 0.068s; command has no test files).
- `go vet ./5gpn/configvalidator/... ./cmd/5gpn-config-validator` and
  `git diff --check` passed.
- `go list -deps ./5gpn/configvalidator` still reports only
  `configvalidator`, its `wire`, and `common/structure` as mihomo packages;
  protobuf support is via the pre-existing `google.golang.org/protobuf` library.

Scope remains configvalidator and this progress record only. No writer/API/nodeinput/
cmd/systemd/installer source changes, installation, activation, commit, push or
production mutation.

## Root full-config parser guard checkpoint

The ordinary mihomo runtime and `-t` entry now reject real or effective UID 0
before `config.Init` or any `executor.Parse*` call. This closes the root `mihomo -t`
semantic-construction path; non-root runtime parsing remains unchanged. One-shot
inspection/state/managed-node modes are separately dispatched before this guard
and retain their own command-specific checks. A focused source-order and UID
boundary regression test passed with `go test . -run
'TestRootCannotEnterRuntimeConfigParser|TestInitRegistersButDoesNotParseFlags|TestRunDispatchesContainerContractBeforeRuntimeStartup'
-count=1`. `go test ./5gpn/nodes ./5gpn/api -count=1` and `git diff --check`
also passed after this edit. This does not establish production unit identity or
complete removal of privileged consumers in packaged scripts; deployment and
remaining installer/CLI paths still require their own evidence.


## Fixed image trusted-asset preload integration (supersedes earlier preload TODOs)

The fixed validator command now requires independently reviewed build-time
`dialect`, `assetCatalogDigest`, and `assetGeneration` pins; missing pins exit 78.
After existing non-root/kernel sandbox admission, it opens only `/assets`, then
`manifest.json` and bounded opaque catalog IDs descriptor-relatively, with
NOFOLLOW/NONBLOCK, root ownership, regular-file/single-link, no-write-bit and
read-only-filesystem checks. It verifies the catalog digest before parsing IDs,
checks generation and total limits, then retains only immutable derived metadata.
No request bytes or connection are processed until preload completes. The worker
then authenticates the fixed root broker and seals syscalls before input.

`Binding` now includes JSON `assetCatalog` and `assetGeneration` alongside the
existing five hashes/policy/dialect fields. They must equal the fixed worker pins;
they select no paths or bytes. The catalog itself is reusable release metadata,
not bound to one baseline: each derived `VerifiedAssets` proof instead binds the
exact request baseline/candidate/operation and catalog generation. Removed the
prototype manifest baseline and ten-minute wall-clock validity requirements;
neither is a sound replacement for broker generation fencing through commit.
A root broker must independently pin and propagate these two new fields and
fence the active release through publication; that writer-side integration is
separately owned and was not changed here.

The existing `5gpn/configwriter/systemd/build-validator-image.sh` now accepts:
`REVIEWED_DIALECT NEW_OUTPUT_DIRECTORY PINNED_CATALOG_SHA256 PINNED_GENERATION
REVIEWED_ASSET_DIRECTORY` (invoke with `sh`). It checks the independent catalog
pin, copies only catalog-named bounded regular single-link files without following
links, writes immutable modes, and embeds all three release pins into a static
worker. It requires Python 3 for bounded strict manifest handling. A digest proves
consistency, not source authentication: no production catalog was invented and no
provider/runtime-cache provenance is asserted. Unsupported asset formats remain
fail-closed. An empty synthetic test catalog is not a production trust artifact.

The asset-aware validator exercises the independent transaction/options/reference
checks but **still cannot approve**: complete pinned runtime constructor and
rule/provider semantics, cache provenance, broker generation fencing and actual
deployment sandbox admission remain gates. No full semantic scope is issued.

Regression coverage now includes successful fixed preload, missing/wrong pins,
generation mismatch, cancellation, writable directory/files, symlink directory/
files, hardlinks, missing files and FIFO denial without blocking. The static
post-seal subprocess also verifies preloaded provider/geodata evidence and
asset-aware validation without filesystem/socket/constructor fallback.

Verification: ordinary targeted tests, race tests, static targeted tests, vet,
and `git diff --check` passed at this checkpoint. A synthetic empty-catalog image
was built locally under `/tmp/5gpn-preload-build.6c9GkX`; its executable correctly
refused root/non-sandbox execution with exit 78. No install, activation, commit,
push, production write or delegation was performed. Earlier verifier checkpoint
claims about manifest baseline/expiry and “no cmd/systemd changes” describe the
older state only and are superseded here.

Cross-component compile probe (`go test ./5gpn/configwriter/...
./cmd/5gpn-config-writer -run '^$'`) found current writer test compilation
blocked by unused `dir` locals at `broker_linux_test.go:189,295,343,368,382`.
The writer command itself compiled. These independently edited writer tests were
not changed by the preload task; the writer owner must reconcile them before a
full-suite completion claim.

## Pure outbound-group compatibility gate

Scoped gap review confirmed that importing `adapter/outboundgroup` or the full
runtime parser is unsuitable here: group parsing constructs compatible
providers, health-check tasks and runtime group state; other runtime parsers may
open paths or initialize networking. Merely being non-root does not make those
constructors suitable after the syscall seal. The largest next self-contained
schema gap selected was outbound-group pure admission, not runtime construction.

Added source-parity type-only mirrors of `GroupCommonOption`, `SelectorOption`,
`URLTestOption`, `FallbackOption`, and `LoadBalanceOption`, decoded with the exact
existing weak `group` decoder (no proxy key replacer). The new gate checks all
common and type-specific fields, supported group types, load-balance strategy,
expected-status range admission via the existing pure mirrored range parser,
and regexp2 filter/exclude-filter syntax, including backtick-separated parts.
Regexes are compiled, never matched; each expression is limited to 16 KiB and
128 parts as an explicit compatibility budget. Unknown opaque fields remain
untouched, and all errors are value-redacted. The stage is called from both
ordinary and trusted-asset reference checking, so neither path can bypass it.

Tests cover schema drift, all four supported types and strategy variants, weak
integer/boolean behavior (quoted booleans are correctly rejected by the pinned
decoder), malformed fields, status/range quirks, regexp2 lookahead, expression
budgets, cancellation, opaque AST preservation, both validation paths and
post-seal static-worker execution. No constructor/runtime dependency was added.

This is one complete bounded pure compatibility stage, **not completion of the
writer's overall semantic-approval objective**. The final unconditional decline
is deliberately retained until all the following conditions are proved:

1. Every permitted changed outbound's full pinned constructor admission is
   independently covered, not merely schema decoding and selected guards. Gaps
   include protocol-specific required/default relationships, cipher/security
   selection, UUID parsing, transport-specific options/resources, Restls,
   TLSMirror, full ECH/REALITY/JLS/ShadowTLS behavior and newer protocol options.
   Existing library credential parsing does not close these other conditions.
2. Any path-based credential requirement has independently fixed trusted asset
   evidence; the current catalog supports proxy-cache YAML and GeoSite/GeoIP DAT,
   not certificate/private-key files. SSH work-budget limits remain an explicit
   supported subset, not runtime equivalence for all encrypted keys.
3. Dynamic group/provider behavior is proved: actual filter matching and ordered
   membership after include/use expansion, exclude rules, defaults, transformed
   caches, health-check interactions, refresh generations and exact runtime
   cache provenance. The new group stage only establishes decode/syntax/strategy
   admission. Its conservative reference graph is not dynamic membership proof.
4. Rule-provider schema/content semantics and the whole rule dialect are covered,
   including unsupported attribute selectors, MMDB/ASN assets and platform-
   dependent rules. Present geodata checks prove bounded format/selector presence,
   not all runtime matching semantics or source provenance.
5. The protected/unchanged full configuration has a separately trusted valid
   baseline contract, or all relevant full-config semantic relationships are
   checked independently. Preserving opaque YAML alone proves no semantic
   validity. URI normalization coverage/provenance must match the broker's actual
   operation contract; the small simple-link normalizer is not such a receipt.
6. Independent release provenance, writer pin propagation, active generation
   fencing through commit, and actual deployed non-root immutable image/kernel
   sandbox admission are verified together. Supplemental seccomp tests and an
   inert synthetic image build are not production deployment proof.

No semantic Verdict or `full-pinned-dialect-v1` scope is issued. No installation,
activation, commit, push, production mutation or delegation was performed.

Final-source gate results for this group increment:
- Ordinary targeted tests passed: validator 0.577s; wire 0.070s.
- `CGO_ENABLED=0` targeted tests passed: validator 0.794s; wire 0.066s.
- Final-source race tests passed: validator 12.847s; wire 2.367s.
- Targeted vet and `git diff --check` passed.
- Dependency inspection still contains only this validator, `wire`, and
  `common/structure` among mihomo packages; no runtime adapter/provider import.


## Rule-provider bounded pure compatibility/content increment

A scoped source review of `rules/provider/parse.go` and the provider strategy
implementations found that runtime parsing wires file/HTTP vehicles, bundle
fetchers, strategy instances and update callbacks. The validator therefore adds
no runtime provider parser/constructor import. `ruleProviderSchema` is mirrored
as a type-only schema with AST source parity to the pinned declaration. The
existing weak `provider` decoder is reused exactly (no key replacer), with
explicit required behavior/type and exact `ParseBehavior`/`ParseRuleFormat`
enum/default admission; interval/size-limit and payload/header fields decode via
the same decoder. Unknown source fields remain intact in caller YAML.

The completely checked content subset is:

- Inline `domain`/`ipcidr`, plus independently pinned external `file`/`http`
  declarations whose exact declaration digest and bytes are present in the
  trusted manifest. Supported external content formats are strict pinned-kind
  `text` and a bounded YAML subset; format empty defaults to YAML. MRS remains
  unsupported.
- Domain lines use the pinned `component/trie.ValidAndSplitDomain`; IP-CIDR
  lines use `netip.ParsePrefix` plus the pinned `netipx.RangeOfPrefix` range
  validity. Content parsing follows the pinned text loop's trim/comment rules.
  Empty inline payload entries retain the strategy's skip behavior. Malformed
  content is rejected rather than copied through the runtime strategy's
  warn-and-skip behavior; valid accepted members thus have a fully checked
  parsed subset, not a claim to model runtime matching.
- Budgets: 128 declarations, 100,000 payload/content lines, 16 KiB per line and
  1 MiB aggregate inline payload; external data remains under existing 16 MiB
  per-asset and 32 MiB aggregate fixed-image caps. Cancellation is checked at
  entries and lines. No I/O, URL resolution, constructors, hash/key work or
  cryptographic analysis is done.

The fixed catalog can hold `rule-provider-text` and `rule-provider-yaml`
entries keyed by provider name and exact AST declaration digest. The declared
format must match the manifest entry kind; YAML cannot be consumed as text or
MRS, and MRS is always rejected. It binds content SHA-256 to the independently
pinned manifest. Unsupported YAML shapes, external providers without matching
manifest evidence, caller-transformed caches or absent provenance remain
rejected by the asset-aware gate. The non-asset
reference checker performs declaration type/schema compatibility only and makes
no external-content claim. Full asset-aware validation still cannot issue
semantic approval.

Regression coverage includes schema source parity, enum/default and weak numeric
conversion, required type/behavior, unsupported formats/vehicles, domain/CIDR
content, comment handling, malformed and overbudget data, declaration/content
binding, preserved opaque root YAML, cancellation, and no approval. Inline rule
provider checks were added to the static post-connect helper. There is no
cryptographic work or bespoke cryptographic algorithm in this change.

This increment does NOT remove these semantic approval blockers: full rule-set
constructor/rule payload parity (especially `classical`, nested expressions,
target/parameter logic, rule-provider target behavior); YAML and MRS provider
format equivalence; text IP-CIDR matching normalization and duplicate semantics;
real file/HTTP cache provenance, transformation and refresh-generation binding;
provider declaration effects from headers/proxy/interval/size limits/path-in-
bundle; dynamic group membership/health checks; all outbound constructors and
path-based credentials; complete geodata/ASN/MMDB matching; root baseline
validity; URI provenance; and verified broker freshness lease plus production
sandbox/deployment evidence. The final unconditional decline remains intact.

Verification: normal targeted tests (validator 0.622s; wire 0.069s; command has no tests), static targeted tests (validator 0.817s; wire 0.068s), final-source race tests (validator 12.881s; wire 2.370s), targeted vet, and `git diff --check` all passed. Dependency inspection includes validator `wire`, `common/structure`, `common/utils`, `common/observable`, `log`, and `component/trie`; it does not include `rules/provider`, `rules/parser`, or `config`. No production mutation, installation,
activation, commit, push or delegation was performed.

### Validator QA reconciliation follow-up

The coherent source has a single three-argument `checkRuleProviderOptions`
entrypoint, and no references to the stale `mustDeclarationDigest` or
`checkRuleProviderAsset` helpers. Normal and static validator/command suites
compile and pass. Removed duplicated declaration checks and added explicit
rejection of orphan rule-provider asset evidence (missing/empty declarations
or a declaration replaced by inline payload), with regression tests. Candidate
byte preservation also has a direct assertion. The unconditional semantic
approval decline remains unchanged.

The QA-referenced release coordinator currently uses `json.Unmarshal` followed
by exact canonical JSON comparison, not `json.Decoder.Decode`; therefore no
Decode exception is necessary. The existing production import/Decode boundary
was retained, and `TestProductionImportBoundary` passes. No writer production
file was changed by this reconciliation.

Final-source verification: normal validator 0.646s/wire 0.066s; static validator
0.776s/wire 0.064s; command has no tests; source-boundary test 0.009s; race
validator 12.794s/wire 2.356s; targeted vet and `git diff --check` passed.
No production mutation, installation, activation, commit, push or delegation.

### Bounded static rule-constructor admission (validator only)

The next pure compatibility increment is implemented without importing or
executing runtime rule constructors. The installed/pinned `net/netip` and
`regexp2` parsers remain the existing solution; no replacement regex engine,
matcher, provider or rule runtime was created. `rule_admission_source.json`
freezes normalized complete function declarations for parser dispatch,
token/parameter splitting, static constructors, logic child selection,
classical admission, enum lookup and integer range primitives. The parity test
fails on source drift, including a negative-control synthetic constructor
change. Differential fixtures use the exact pure `netip.ParsePrefix` and
`regexp2.Compile(..., IgnoreCase)` primitives read from those sources. They are
not live runtime-constructor differentials: importing `rules/common` would
initialize its broader runtime dependency graph. Neither test nor production
code imports it.

Exact new provider subset: inline payloads and independently manifest-pinned
**text** classical content accept nonempty DOMAIN/SUFFIX/KEYWORD/WILDCARD,
DOMAIN-REGEX, IP-CIDR/IP-CIDR6/SRC-IP-CIDR, IP-SUFFIX/SRC-IP-SUFFIX, NETWORK,
SRC/DST/IN-PORT, DSCP, PROCESS-NAME/PATH (plain, regex and wildcard), IN-TYPE,
IN-USER, IN-NAME and REMATCH-NAME, plus AND/OR/NOT over that same subset. The
existing pure payload checks are reused. As in the pinned constructors,
arbitrary nonempty domain/wildcard strings are not newly restricted to valid
DNS syntax; prefixes retain non-network host bits and IP-CIDR6 does not add an
IPv6-only restriction. Unknown ordinary-rule parameters remain ignored;
case-sensitive `src` implies `no-resolve`. Parameter position is captured by a
four-result token parser and regression fixtures, but these flags do not affect
constructor admission or invoke matching. Root/sub-rule sequence entries take
targets; logic children and classical entries use `needTarget=false`. Thus an
ordinary classical third token is a parameter, not a resolved adapter, while
commas remain part of classical regex payloads. MATCH, RULE-SET and SUB-RULE are
rejected everywhere in this classical subset; geodata/ASN and UID are also
rejected, even though some may be accepted by a fully initialized runtime.

Explicit compatibility work caps: 1 MiB cumulative visited rule bytes (including
nested revisits), 100,000 rule visits, existing depth 32, regex patterns 4 KiB,
128 regex compiles and 64 KiB cumulative regex input, and a conservative lexical
cap of 64 opening parentheses per regex (including escaped/class literals).
One work budget spans root/sub-rule sequences; a separate budget spans all
inline/external classical provider declarations and contents in each provider
validation pass. These are deliberate subset limits, not a claim of exact
resource bounds or interruptible regex compilation: cancellation is checked
before/after compilation and the independent worker watchdog remains required.
No regex is matched. Group filters and geosite regexes are not covered by these
new rule-specific caps and retain their prior limits/residuals. Error messages
for rule regex, prefix and integer parse failure no longer disclose payloads.
Unknown YAML remains untouched; the integration regression includes an opaque
root field and exact candidate-byte preservation.

Provider asset evidence with valid bounded classical text now passes its
partial gate, but full `ValidateWithAssets` still declines. Static sealed-worker
coverage exercises classical nested domain/IP and lookbehind compilation after
new opens/sockets/exec are denied. Remaining blockers include complete runtime
rule constructor/effect/matching equivalence, geodata/ASN/platform behavior,
YAML/MRS provider formats, real cache transformation/refresh/provenance,
outbound constructors/path credentials, root baseline validity, URI provenance,
and full broker/publication/sandbox integration. The unconditional semantic
approval decline is unchanged. **Parent must run full integration**; this lane
only verifies validator and validator-command packages.

Verification on final source: normal validator 0.594s/wire 0.067s; static
validator 0.885s/wire 0.066s; command has no tests. Targeted vet and
`git diff --check` passed. No production mutation, install, activation, commit,
push or delegation occurred.
Final-source race validator 12.929s/wire 2.359s passed; production dependency
inspection found no `rules`, `rules/*`, `config` or `config/*` imports.

### Strict YAML rule-provider asset subset

The next validator-only increment adds independently pinned
`rule-provider-yaml` content, without opening paths or invoking the runtime
provider parser. Source review of `rules/provider/provider.go` confirms default
and explicit `yaml` use the line-oriented YAML branch, while `text` and `mrs`
have distinct paths. Its YAML model exposes `payload` and `rules`; at each body
iteration the runtime uses `rules[0]` if nonempty and then `payload[0]` if
nonempty (payload wins if both are populated). To avoid the runtime's silent
partial/skip behavior, this gate accepts neither both keys nor any unrelated
root field: exactly one nonempty block `payload` or `rules` sequence, one
nonempty string item per separate physical line. Flow sequences, inline items,
multiple items on a physical line, aliases/merge keys, duplicate/trailing YAML
documents, extra keys, folded/literal scalars, wrong scalar types, unsupported
behaviors, malformed members, blank entries and overbudget data are rejected.
Payload/domain and rules/domain use the pinned trie admission; IP-CIDR YAML
uses `netip.ParsePrefix`; classical YAML entries use the bounded static subset
documented above. Parser acceptance quirks outside this subset are deliberately
not certified. No MRS bytes are interpreted or admitted.

The existing fixed image loader already verifies content digest and shape
bounds; its asset kind union now permits `rule-provider-yaml`. Every external
rule-provider entry must match declaration digest, provider identity and exact
text/YAML format kind; orphan and cross-format evidence is rejected. The test
suite has a source fence for provider schema plus YAML payload field/selection
precedence, valid domain/IP/classical fixtures, malformed/ambiguous/multiline/
trailing-document rejection, text/YAML/MRS kind mismatch, candidate byte
preservation, and no-approval checks. A static sealed-worker fixture exercises
classical YAML parsing with the supplemental post-connect filter in force.
`ValidateWithAssets` still has its unconditional final decline.

Verification for this increment is pending the final normal/static/race/vet
pass below; parent full-integration tests remain required. No operation, API,
writer, production install/service or publication code was changed.

Final YAML-stage verification: normal validator 0.599s/wire 0.070s; static
validator 0.918s/wire 0.066s; command has no tests; race validator 13.001s/wire
2.377s; targeted vet, `git diff --check`, and runtime dependency inspection
passed. No `rules/*` or `config/*` package is in the validator dependency graph.
The unconditional `ValidateWithAssets` decline remains unchanged. Parent full
integration remains required.

### YAML provider review correction

Parent review identified a concrete strict-subset hole: `yaml.v3` permits
non-string sequence nodes even though the runtime `RulePayload` fields are
`[]string`. The YAML gate now explicitly requires every content item to be a
nonempty `yaml.ScalarNode` with tag `!!str` before reading `Value`; numeric,
bool, null, timestamp, mapping and nested-sequence items are rejected. This is
intentional subset behavior rather than relying on incidental `Value` output.
The gate also checks context before parsing, after parsing, on every physical
line, during line-shape validation, on every line-number pass and before each
content item. Tests cover all non-string node kinds and deterministic
pre-parse/physical-line cancellation. `AssetEntry.Kind` documentation now
lists `rule-provider-yaml`.

Focused final verification: normal validator 0.694s/wire 0.075s; static
validator 0.814s/wire 0.067s; race validator 13.658s/wire 2.379s; targeted vet,
`git diff --check`, and runtime dependency inspection passed. An initial
combined static run transiently reported the pre-existing plain-proxy source
fence as incomplete; the focused fence passed and the subsequent full static
run passed. The final semantic approval decline is unchanged; no writer/API,
operation, installation, service, commit or push changes were made.

## Narrow plain HTTP/SOCKS5 constructor-admission stage (2026-12-22)

Added `plain_proxy_admission.go`, an unexported pure profile recognizer wired
into `checkChangedOptions` after bounded plain-node schema decoding. It proves
only the pinned constructor-admission subset: HTTP or SOCKS5, TLS disabled,
without an enabled smux wrapper. It cannot issue a Verdict or claim dialer
resolution, reachability, authenticated transport, or whole-config compatibility.
TLS-enabled and mux-enabled options remain outside this profile and continue
through existing partial gates; the final semantic decline is unchanged.

The profile preserves source behavior for TLS-ignored verifier/credential
strings, including malformed inline material and path-looking values: when
TLS is false they are schema-decoded but never parsed or opened. It adds no
endpoint validity, port range, authentication, HTTP-header, SOCKS5 UDP,
interface/routing-mark or dialer-name rejection beyond source schema decoding.
Absent required name/server/port differs from present null, which the shared
weak decoder leaves at zero values. The existing stricter disabled-h2mux policy
remains deliberately narrower than ParseProxy; enabled TLS/mux is not certified.
No source YAML, unknown fields or credentials are re-encoded or modified.

Source-only normalized complete function snapshots cover ParseProxy (including
post-constructor smux handling), HTTP/SOCKS5 constructors, base/dialer helper
chain, wrapper constructors, UUID allocation and DNS preference decoding.
Both constructor TLS branches have drift negative controls. Existing independent
field/tag/type schema parity remains mandatory. No runtime adapter constructor
is imported or executed, including in tests. The fixture matrix covers weak
scalar/key conversion and exact defaults, missing versus null required fields,
malformed syntax/encoding, zero/negative/oversized ports, ignored disabled-TLS
credentials/verifiers, HTTP headers, disabled/malformed/enabled smux, cancellation,
redacted errors, opaque AST preservation and reaching the final no-approval gate.
This is source-fenced pure primitive testing, not executed runtime-constructor
differential evidence; root/runtime constructors remain prohibited.

Final verification: normal validator tests 0.676s / wire 0.068s; focused race
(profile/source-schema/weak-option/transport/bound-option tests) 1.351s;
`go vet ./5gpn/configvalidator ./5gpn/configvalidator/wire` and `git diff --check`
passed. No rule/assets, writer, API or runtime constructor files changed in this
increment; no production, installation, service, commit or push operation.
Residual global semantic, dynamic membership/provider provenance, protected
baseline, release/deployment and independent full-approval gates remain open.


## Regex-free, provider-free group membership stage (2026-12-22)

Added `group_membership.go` and necessary reference-path integration. This is
an inert ordered name plan for select/url-test/fallback/load-balance only when
filter, exclude-filter and exclude-type are empty and effective provider use
is empty. include-all-providers replaces explicit use (including replacement
with empty); include-all-proxies appends sorted configured static names only,
retaining explicit ordering and duplicates. Empty fallback insertion occurs
only inside the include-all-proxies branch. Ordinary empty groups fail;
post-expansion group/provider collision fails. Builtin/static fallback must
resolve and cannot be a group. Explicit group members remain group names, not
recursively expanded leaves. Existing conservative dependency graph checks are
retained and not replaced by resulting membership.

Provider-backed and regex/type-filtered groups are explicitly unsupported by
this profile, not accepted/certified. Existing independent necessary schema,
reference and asset gates continue, and both Validate and ValidateWithAssets
still unconditionally decline semantic approval. No regexp matching, runtime
adapter/group/provider/config constructor, health check, file/network read,
selection or live runtime version proof is introduced. Provider order is not
invented from VerifiedAssets.leaves. Fallback checks retain the reference
layer's conservative static/builtin-only policy; this is not a claim of full
runtime-dialect equivalence (notably implicit GLOBAL availability/order).

Work for reference occurrences, group visits, static-name collection and
emitted membership is cumulatively bounded across all groups by MaxTreeNodes,
with checks before appends and context guards during expansion. Source YAML,
opaque fields, credentials, option slices and catalogs remain untouched.
Source-only normalized complete declaration snapshots with exact inventory
cover ParseProxyGroup/getProxies/getProviders, NewGroupBase/GetProxies, the four
constructors, parseProxies and proxyGroupsDagSort. Negative controls fence use
replacement, include-all branch location, append order and compatible bypass.
These are drift fences and source-derived fixtures, not an independent executed
runtime-constructor oracle.

Parent also audited the current plain_proxy_admission_test.go following its
previous whole-file rewrite. Current fixture matrix/source fences remain;
explicit entry/post-decode cancellation, HTTP header fixtures, final no-approval
and sanitized-error checks have now been added. Historical byte-for-byte test
preservation cannot be established from git because this new test file is
untracked; no such preservation claim is made.

Initial membership validator normal/race/vet and writer/API/command regression
all passed. Final tests after adding cancellation and asset-path no-approval
fixtures are tracked separately in parent membership-final logs. No deployment,
production, service, install, permission, commit, push or reset operation.
