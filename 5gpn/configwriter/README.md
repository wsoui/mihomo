# Bounded config writer: unactivated implementation

This package now includes inert AST planning, a descriptor-relative transaction
backend, an unactivated one-shot broker with listener admission, a fixed-endpoint
client, and narrow views. **It is not a production-ready writer or a complete
privilege boundary.** The independent semantic validator still fails closed;
production API/CLI/installer callers have not been switched. `Plan.Commit`
remains blocked; transaction tests use sequencing-only validator doubles.

The public endpoint is the ADR's `/run/5gpn/config-writer.sock`. Activation
consumes only addressed/named fd 3, checks trusted directories/socket metadata,
and uses Linux Unix socket diagnostics to bind the descriptor's socketfs inode
to the endpoint's VFS inode/device. The existing pinned `mdlayher/netlink`
library supplies diagnostic framing; no dependency was added. Missing diagnostic
support fails closed. No listener creation, untrusted-path unlink, service
installation or activation is performed here.

The client authenticates broker UID0 before sending. Any lost/malformed response
after transmission starts yields `commit_unknown` with no automatic retry or
direct-write fallback. Authorized node/fallback reads and revision reconciliation
are implemented at the broker/client layer; public API integration remains open.
Typed CAS conflicts preserve the current public revision without backend details.
See `docs/5gpn-writer-implementation-progress.md` for checkpoint evidence and gaps.

## Implemented invariants

- Sealed typed import/update/delete/fallback operations; no filesystem path,
  mode, command, generic patch or whole-candidate write authority in requests.
- Single-document UTF-8 plain YAML with fixed byte/depth/node/scalar budgets and
  a 512-static-node limit applied to every operation, including fallback;
  rejects aliases, anchors, merges, custom/nonstandard tags, duplicate/non-string
  keys throughout baseline and payload, not just the edited node. yaml.v3 is the
  existing pinned dependency. No additional dependency, parser constructor,
  subprocess or filesystem/network access is introduced.
- Root-owned construction (in memory) and post-serialization exact tree-delta
  verification: kind/tag/value/map-key order/sequence order; formatting/comments
  can normalize. Unknown node fields, nested values, provider references,
  credentials and unrelated trees are not stripped. No reduced node DTO.
- Same-name full-node update only; import appends names only at Proxies.proxies;
  deletion removes only the selected node/member and conservatively blocks any
  surviving scalar mentioning the name. This conservative delete check can
  reject benign coincidences; it is not complete dialect reference validation.
- Fallback only changes the adapter token of the last MATCH scalar, retaining
  guards, preceding MATCH and suffix. Rejects comma/control injection, DIRECT,
  reserved built-in names, groups and non-leaf types. The concrete adapter
  catalog matches currently selectable static leaves, including legacy
  wireguard/openvpn/tailscale/zerotier nodes that remain valid when already
  present; this does not permit importing those prohibited node types. A
  concrete static proxy named `DNS` remains valid because selectability is by
  adapter type, not that spelling. Provider-only targets explicitly fail with
  a catalog gate; they are NOT silently removed from existing runtime/API behavior.
- Node public revisions stay full SHA-256 hex; fallback stays first-16-byte hex.
  Internal candidate/baseline/operation binding uses full hashes plus policy and
  trusted dialect/build choice. Byte slices are privately copied.
- Worker unavailable/error, cancellation/late success, negative/invalid verdict,
  changed hash/build/policy fail closed. An interface is NOT worker isolation.
  It assumes a trusted implementation that honors cancellation; there is no
  goroutine timeout workaround, panic swallowing, or semantic fallback.
- Saved/runtime states are distinct types, including `commit_unknown`. The
  planner alone cannot save. The Linux backend reports durable saved state only
  after fsync/readback; runtime apply remains outside the broker.

The YAML byte cap applies before yaml.v3 parsing; depth/node/scalar budgets are
checked iteratively **after** yaml.v3 syntax parsing and before our recursive
transforms/comparison. They do not bound yaml.v3 internal allocation/CPU. Worker
or broker resource limits, parser fuzzing and measured memory/response limits
remain required. Do not characterize this as a preallocation-safe YAML parser.

## Source/call-path audit at trusted task HEAD a325d7f

| Consumer | Finding / disposition |
| --- | --- |
| `5gpn/nodes/import.go` | Both `adapter.ParseProxy` sites remain in legacy non-isolated import/URI paths. Must never be called by a root broker. |
| `5gpn/nodes/store.go` | Import/update/delete and preview reach `validateCandidate`, set process-global paths and call `executor.ParseWithBytes`. Existing CLI/API retain this legacy behavior; NOT converted or certified. |
| `5gpn/nodes/persist.go`, `lock*.go` | Existing nodes lock/CAS/backup/fsync is reusable only after stronger trusted-path/metadata review. Post-rename rollback/ambiguity behavior is not the ADR result model. NOT used by this package. |
| `5gpn/api/fallback.go` | Separate direct writer/backup, no shared nodes lock; weaker file safety/durability and old suffix rewriting. NOT safe to share root authority; unchanged, not secretly connected as fallback. |
| `5gpn/api/nodes.go` | Uses legacy store; reload separately executes full parser in runtime. Existing authorized `NodeView.Config` and credentials untouched. |
| `main.go` testConfig branch | `-t` reaches `executor.ParseWithBytes`/`executor.Parse`; no independent non-root semantic validation. Root `-t` on service-influenced values remains a release blocker. |
| `5gpn/nodes/cli.go` | Root operator can invoke legacy local import/delete/preview, including constructors. Must be rerouted to independent validator + common transaction (or explicitly disabled in managed deployment) before enablement. |
| `5gpn/configinspect` | Existing projection via `config.UnmarshalRawConfig` / managed controller checks, no proxy constructor. Left unchanged per ADR; not a substitute for inert broker parse or validator sandbox. |
| Installer/configguard/upgrade consumers | Companion source is available at `/root/.openclaw/workspace/tmp/5gpn-review-evidence-20261220/installer-release-bundle`, outside this worktree. It still needs a separately preserved implementation checkout and coordinated migration/tests; source availability is not a blocker. |
| Other YAML writers | Legacy paths above are NOT proven mutually exclusive. No new enabled writer is introduced. A single transaction lock for CLI/API/fallback/install remains a mandatory enablement gate. |

No legacy endpoint was disabled in a way that would silently break full YAML
editing, provider leaves or authorized credentials. This deliberately leaves the
new path unusable rather than masquerading partial validation as a completed
privileged writer. Existing code is not made safe merely by this addition.

## Exact remaining enablement gates

1. Independently managed one-shot non-root validator, minimal read-only image,
   no candidate-selected host files/network/exec/write, pinned build/dialect,
   side-effect denial/cgroup lifetime enforcement, actual identity and reverse
   socket peercred tests. Full protocol/reference/cycle/provider semantics;
   URI/Base64 conversion stays non-root. This package handles normalized YAML
   only, and does not claim full-dialect compatibility validation.
2. Broker framing/identity/listener activation admission, fixed trusted paths,
   ancestor/ACL checks and descriptor-relative transaction operations exist and
   have disposable tests. Broker executable/account reconciliation and complete
   activation packaging remain open. No service/account/socket is installed.
3. One shared durable transaction for EVERY writer, lock held across baseline,
   worker validation, exact candidate check, CAS, backup, atomic publication,
   directory fsync/readback. Real concurrent node/fallback/CLI/install tests and
   injected IO/crash failures before/after rename; uncertain publication returns
   `commit_unknown`, not fake rollback/not_saved. Backend temporary-filesystem
   CAS/concurrency/IO-boundary tests exist with sequencing-only validators;
   coordinated legacy-writer integration and actual crash/power-loss tests do not.
4. Convert or explicitly disable managed root CLI, installer/upgrade/root `-t`
   consumers before any low-trust saved payload can later reach root parsing.
   Companion installer evidence source is available at the path listed above;
   integration is unfinished engineering, not a missing external input.
5. Route APIs through authenticated broker with no direct-write fallback;
   verified provider catalog binding; full authorized NodeView.Config/credential
   view, public revision shapes and full protocol compatibility corpus; report
   saved vs actual runtime revision separately after reload/readback.
6. Disposable Linux end-to-end sandbox/transport/filesystem/packaging validation,
   resource/response caps, power-loss recovery and independent security review.

## Tests and their limits

Current Linux suites additionally cover real temporary filesystem persistence,
CAS races/failpoints, peer UID checks, activation descriptor/path/inode binding,
actual cross-UID clients, strict framing/request IDs/queue/rate budgets, full node
views, and uncertainty/reconciliation. Positive validator doubles prove sequencing,
not semantic approval. Service-manager mount/FD/lifetime isolation, coordinated
legacy-writer migration and production end-to-end execution remain unverified.
See the dated progress checkpoint for exact commands and limitations.

### Historical initial planning-slice evidence (not current full-tree validation)

The original planning-slice `go test ./5gpn/configwriter` covered synthetic exact-delta tampering, nested
credentials/reference preservation, rename/prohibited import rejection,
YAML hostility/budgets, fallback injection/DIRECT/group/type rejection and MATCH
suffix retention, public revisions/stale baseline, input immutability, advisory
worker crash/disconnect/timeout/binding failures, disabled persistence and
concurrent planning. The concurrent test proves **no IO/commit fallback**, not
file-lock correctness. Worker tests use test doubles and prove contract handling,
not cross-UID isolation. A fuzz target independently checks protected trees.
At that initial slice real CAS/IO/worker behavior did not yet exist. Later Linux
backend/transport tests above supersede that limitation only within their stated
scope. No production fixtures/secrets.

Verified after the independent review fixes: `go test -race ./5gpn/configwriter -count=1 -cover`
passed (86.4% statement coverage), `go vet ./5gpn/configwriter`, unchanged
compatibility packages `go test ./5gpn/nodes ./5gpn/api ./5gpn/configinspect -count=1`,
the complete `go test ./5gpn/... -count=1` subsystem suite, and the full
`go test ./... -count=1 -timeout=6m` repository suite all passed. One actual
5-second `FuzzPrepare` run (`-parallel=2`) passed 5,342 executions; this is a
smoke check, not exhaustive fuzzing. An attempted second fuzz target did not
exist and is not counted as a validation. The historical planning slice had no other mihomo production imports. Current
writer additionally imports the pure validator/wire packages and pinned transport
libraries; import-boundary tests still reject runtime constructors and Node.Decode
hooks. The earlier full-repository pass does not certify all later additions.
