# ADR: typed root persistence broker with unprivileged node validation

- Status: **DESIGN ONLY, revision 4; incorporates parent-relayed conditional architecture review (§9), not implementation approval**
- Date: 2026-12-21 (initial proposal 2026-12-20)
- Implementation base: `6d238fc4529b92f4381f3ec6909481a7df63f5ef`
- Initial ADR commit: `d7433df58680508bfaa389bb81fa6f6a160765e7`
- Parent-relayed product requirement: preserve Web CRUD, full single-node YAML
  editing and existing authenticated node-config visibility. No new direct
  end-user authorization or production state is asserted by this lane.
- No broker/validator implementation, service installation, migration, production
  action or push is authorized by this document.

## 1. Decision and corrections to initial proposal

Recommend a fixed AF_UNIX **typed persistence broker**, not a generic root YAML
writer/executor. Root parses only bounded plain YAML syntax into inert
`yaml.Node` trees, constructs the exact operation-specific candidate itself,
checks an explicit AST delta and performs secure CAS persistence. Root never
calls `adapter.ParseProxy`, `executor.ParseWithBytes`, `config.Parse*`, provider,
rule-adapter, TLS key loader, or caller-directed executable/path handling.
Protocol-specific semantic validation runs in a separate, independently
sandboxed non-root validator process. Runtime apply remains in `fivegpn`.

This replaces the initial ADR's incomplete field allowlist approach:

1. `/run/5gpn` is **root:fivegpn 0750**, socket **root:fivegpn 0660**. A root
   0700 parent prevents service traversal and is not a viable alternative.
2. Fallback UI retains its existing `group` field spelling but means a **real
   leaf proxy**, not a proxy group. The historical contract remains leaf-only;
   DIRECT is not added by this design, and selectors/groups are never accepted.
3. Full single-node YAML and credentials in an already authorized `NodeView.Config`
   remain available. Credentials are not themselves a privileged operation.
   Logs/errors/metrics still redact secrets; normal authorized API responses
   must not silently lose existing fields. Arbitrary *whole-config* YAML write
   remains prohibited; a bounded YAML node payload is expressly permitted.

**Feasibility conclusion:** noninterpreting persistence can preserve opaque node
fields without giving them root interpretation, provided all subsequent root
consumers obey the same boundary. Current source has subsequent root CLI and
installer full-parse paths that violate this condition. That is a concrete
cross-lane implementation prerequisite, not a reason for an indefinite field
allowlist exercise. Without fixing those paths, the broker is NOT safe to ship.

### Final implementation boundary

This is the smallest implementation that can satisfy the retained Web contract;
it is not a new general-purpose configuration framework:

1. **Root broker:** one fixed AF_UNIX server, one closed request union, one
   fixed config tree, one shared transaction library. It parses only bounded
   plain YAML syntax into `yaml.Node`, performs the operation-specific AST
   transform and protected-delta proof, and owns the durable rename. It never
   constructs a proxy, provider, rule, TLS key pair or full mihomo config.
2. **Validator:** one fixed systemd-managed `fivegpn-validator` process, exact
   non-root UID, read-only minimal image/assets, no IP networking, no unrelated
   Unix sockets, no writes or child processes. It receives bytes, not paths,
   and performs the existing protocol/dialect semantic checks in that sandbox.
   A validator verdict is advisory until the root broker recomputes the bound
   hashes and AST delta.
3. **Runtime:** the ordinary `fivegpn` process remains the only process that
   applies the saved configuration. It reports live/reload state separately;
   the broker never reloads, restarts, executes or grants a command.

The transaction holds the root lock from the post-lock read through validator
verdict, candidate recheck and publication. A validator timeout, disconnect,
hash/build mismatch or side-effect denial aborts without a write. No second
root parser is introduced to compensate for an incomplete validator. The
implementation may add pure schema/reference checks to the validator, but may
not widen either process's authority to make an existing constructor pass.

Migration planning is intentionally out of this ADR. The separately reviewed
offline migration planner owns that artifact; this document only states the
writer/validator boundary that a future migration must satisfy.

## 2. Existing solutions preflight / reusable pieces

- `5gpn/nodes` already supplies AST node edits, URI/Base64 conversion, revision
  checking, flock and durable save primitives. Reuse after separating pure
  transforms from `import.go`'s two `adapter.ParseProxy` calls and `store.go`'s
  `validateCandidate` -> `executor.ParseWithBytes`. Do not call today's Store
  import/update/delete wholesale as root. Current local CLI is not an RPC API:
  it accepts operator paths and crosses the parser boundary.
- `5gpn/api/fallback.go` provides the terminal MATCH transform but weaker
  persistence (no shared CAS lock, nofollow/single-link checks, file/dir fsync;
  best-effort ownership). Reuse the transform only, behind shared persistence.
- Linux `x/sys/unix` has `SO_PEERCRED`, `Ucred`, `GetsockoptUcred` in the pinned
  dependency. Local systemd 257 manuals document filesystem `ListenStream`,
  `SocketUser/Group/Mode`, `Accept=no` and socket activation. No in-repo broker
  exists. Parent-reported systemd 259.9 on another host is not locally verified.
- systemd can start a **distinct validator service with User=/Group= set before
  exec**, read-only mount sandbox and no network; this avoids building a custom
  root subprocess launcher or giving broker a systemd control API. See §6 for
  the exact recommendation and its cost. No paid platform required.
- Before choosing a custom broker, these existing built-ins/libraries were
  inspected; no generic external root executor is needed. The initial network
  search failed, so no external official-project survey completeness is claimed.
- Root immutable base + service overlay would preserve opaque options too, but
  needs a new effective-config merger, split secret/fallback semantics, effective
  revision/inspector/installer compatibility and crash recovery. It is more
  invasive and does not by itself stop a later root `mihomo -t` from interpreting
  the combined result. Prefer the narrow broker if subsequent root consumers
  can be changed; do not implement both.

## 3. Threat model and required invariants

Assume the network-facing `fivegpn` daemon is compromised. Socket access is not
proof that a human approved each operation. Existing authenticated API/session/
CSRF protection remains required but is outside broker authorization.

Root authority is exactly: read one fixed root-owned config, preserve the
protected AST, modify static proxy entries plus mechanically necessary `Proxies`
selector member names, or replace only the final MATCH target; create fixed
backup/lock/temp files in the same fixed tree; commit atomically. No request
can choose paths, command, environment, file owner/mode or top-level settings.

An opaque `certificate: /root/...`, `private-key`, `plugin-opts`, `dialer-proxy`,
URL, or unknown nested field is **data to root**. It does not become safe because
it is a string, but root never interprets it. It may be interpreted only by the
sandboxed validator or the existing restricted runtime identity. Root must not
turn low-privilege chosen data into a later privileged operation. This includes
installer checks, local CLI, backup inspection, configguard and upgrades.

No arbitrary YAML includes, custom tags, aliases/anchors/merge keys or dynamic
field hooks in root's accepted tree. Plain YAML maps require unique string keys;
sequences and bounded standard scalar tags only. These syntax restrictions
prevent crossing a node subtree boundary via references or parser ambiguity.
Existing import already rejects node anchors/aliases. If an existing operator
config uses cross-scope aliases/merge keys, fail closed and identify the exact
unsupported construct; do not flatten/drop it silently. Normalization requires
an explicit root-reviewed migration, not Web RPC.

## 4. Socket, identity and protocol

### Filesystem access and exact peer identity

Fixed public broker socket `/run/5gpn/config-writer.sock`:

- `/run` and every ancestor trusted root-owned, non-service-writable; fixed
  `/run/5gpn` root:fivegpn **0750**, no ACL granting extra writers.
- Socket root:fivegpn **0660**, `Accept=no`, fixed `ListenStream`; group has
  directory r-x (traverse) but no write/unlink/create authority. The socket's
  write bit allows connect; directory x is independently required.
- Isolated local DAC probe on 2026-12-21 used temporary root:GID65534 directory,
  root:GID65534 0660 Unix socket and child UID/GID65534 with groups cleared:
  0700 -> `stat` EACCES/13; 0750 -> stat succeeds and socket W access true.
  This verifies DAC traversal/access only, not production identity, actual
  broker connect/authentication, activation or end-to-end behavior.
- Per accepted connection, `SO_PEERCRED` kernel UID must equal the startup
  trusted numeric `fivegpn` account UID, not JSON UID, group or asserted PID.
  Check account identity has not changed before accepting authority; NSS/account
  reconciliation must not reassign UID to another user. Deny root on this
  service socket as well: offline root CLI is a separate deliberate path.
- Listener fd must be the expected AF_UNIX stream/listening endpoint with fixed
  path/inode/owner/mode; reject unexpected activation descriptors. No TCP/abstract
  socket alternative. Never delete an untrusted preexisting path. Only systemd
  manages lifecycle; daemon cannot replace socket/unit/binary or parent dir.

One length-prefixed JSON request per connection, one response, then close.
Proposed frame cap **8 MiB** accommodates escaped 1 MiB node text plus JSON/view
expansion; decoded import/update content <= existing **1 MiB**, entire saved
config <= **16 MiB**, <= **512 static nodes**, <= **256 bytes/name**. Syntax
parser budgets: depth 32, 100,000 YAML/JSON tree nodes, max scalar 1 MiB; reject
before recursive processing exceeds budget. Final serialized candidate must fit
config limit. Response cap must preserve a full allowed node view: **128 MiB**
worst-case JSON escaping envelope for <=16 MiB config, streamed under accounting
without unbounded duplication. Heavy response cap and memory limits require a
measured implementation test; do not silently truncate config/credentials.

Proposed 10s IO deadline / 30s wall budget, 1 mutation/validation in flight,
4 queued accepted requests, backlog 16; 30/minute per authorized peer, burst 10.
Closed JSON envelope, duplicate keys/unknown RPC fields/version/op/invalid UTF-8,
trailing JSON/multiple frames, truncation and overflow rejected. Opaque unknown
**node YAML keys are different from unknown RPC control fields** and are kept.
If a valid config exceeds newly proposed depth/count budgets, report explicit
compatibility conflict; no silent edits or fake success.

### Typed operations, existing external contract preserved

`version=1`, bounded request ID, operation-specific JSON object:

- `nodes.list {}` -> existing revision/group/Nodes, including full `config` YAML
  for each static node; only same authenticated management endpoint exposes it.
- `nodes.preview {revision,content}` / `nodes.import {revision,content}` ->
  existing supported URI/Base64 or node YAML import forms. Worker converts and
  validates nodes; root receives bounded concrete node trees, verifies allowed
  changes and constructs its own candidate. Top-level import wrapper may have
  `proxies` as current importer accepts; other keys cannot become config edits.
- `nodes.update {revision,name,content}` -> **full single-node YAML**, not a
  reduced DTO. The replacement name must exactly equal the requested existing
  name, as `nodes/store.go:392-398` already requires; rename is rejected. Replace
  only that node mapping; all membership and other nodes remain unchanged.
  Preserve duplicate-name and dependency checks. No request-supplied whole
  config/candidate is trusted as write authority.
- `nodes.delete {revision,name}` -> exact named deletion with conservative
  known reference checking; no generic patch.
- `fallback.get {}` / `fallback.set {revision,group}` -> keep existing field
  name `group` and response shape. Target class is real leaf, not select,
  fallback, URLTest, load-balance, relay, REJECT, DNS, PASS or GLOBAL. Only the
  last MATCH target changes; guards and all other rule fields remain equal.

**DIRECT behavior, verified not guessed:** `5gpn/api/fallback.go` currently
sets `isFallbackGroupAvailable=tunnel.IsClientRouteProxy`; `publishEgressProxyNames`
excludes `name==DIRECT`, and `clientRouteProxySelectable` excludes `C.Direct`.
Therefore exact `6d238fc` backend fallback PUT rejects DIRECT. This ADR keeps
the historical leaf-only contract and adds no DIRECT behavior. Provider-generated
leaves may appear in live leaf catalog; worker must
validate an exact immutable runtime catalog snapshot/revision or reject stale
membership. Root checks target is a bounded scalar and worker approves its class;
no root provider initialization or network to discover dynamic targets. A catalog
asserted by a compromised daemon is not independent semantic evidence. Worker
can classify static targets from the fixed snapshot offline; provider-only names
need verified preexisting RO provider snapshot bound to the same revision, or
only runtime availability validation with an explicit scope label. Do not fetch
providers or silently exclude previously selectable provider leaves.

Wire exposes bounded errors and existing authorized node config, never root
full-config/controller secrets/backup files. Audit logs: operation, peer UID,
request ID, baseline/candidate hash, result; no payload, credentials, certificate,
full error trace or path. Disable coredumps for all three processes. Existing
credential visibility is retained, not expanded to new HTTP principals.

## 5. Root noninterpreting AST-delta proof

Root owns the baseline, transformation and final bytes, not a worker-produced
whole config. Root uses YAML **syntax nodes only**, no `Decode` into structs with
custom unmarshalling. Bounds/duplicates/tags/references checked before descent.

For baseline B and candidate C under exact revision CAS, protected projection P
starts with every top-level subtree except the two entire entries
`proxies` and `proxy-groups`. Add per-group protection: group count/order, names
and all group fields are identical, except that import/delete may change only
the scalar-name sequence at the unique exact `name: Proxies` group's `proxies`
field (`Proxies.proxies`). All other groups and fields remain identical. For
fallback only, additionally exempt the adapter token of the exact last MATCH
scalar from the otherwise protected rules subtree; every other token is equal.
Missing/ambiguous target structure is rejected, never guessed. No operator can
choose this projection. Each operation applies the narrower exact delta:

- Import: append validated nodes and mechanically append only their unique new
  names at exact `Proxies.proxies`; old nodes/member order remain identical.
- Update: replace exactly one same-name node mapping; reject rename. Every other
  node and the entire `proxy-groups` subtree, including membership, are identical.
- Delete: remove exactly the selected node and mechanically remove only its exact
  member name at `Proxies.proxies`; retain all other node/member order and fields.
  No general membership editor or group creation/reordering is authorized.
- Fallback: proxies/groups identical; root locates last MATCH itself and replaces
  its adapter token only, preserving other tokens. Existing transform rewrites
  `MATCH,<target>`; do not silently discard extra tokens if present: preserve
  validated suffix or report unsupported format explicitly.
- No deletion/reordering of guarded rules or provider/group/listener/secret/TLS/
  controller/root extension settings. Any other difference rejected regardless
  of worker response. No caller-chosen path, backup, owner, template or mode.
- Unknown fields **inside one node** survive exactly in the syntax tree including
  scalar tags/values and nested structure; root never branches on their meaning.
  `name` and `type` are structural identities, existing protocol defaults such as
  `proxy-protocol:false` remain explicit. Unrelated opaque fields are untouched.
- Serialize then parse as inert AST again, recheck P and exact delta; duplicate
  keys, alternate scalar tags and aliases cannot reinterpret a proxy value as a
  top-level key. Formatting/comments may change as current store already does;
  AST tag/value/order comparisons, not textual substring diff, establish scope.

What this proves: node text cannot change the protected root controller fields
or root-selected filesystem target through YAML structure. It does **not** prove
protocol correctness, safe runtime network targets, arbitrary future root decoder
behavior or parser memory safety. yaml.v3 itself remains trusted root attack
surface; fixed budgets, memory/CPU limits and fuzzing are mandatory.

Reference policy is separate from privileged side effects. Preserve `dialer-proxy`
and supported provider/group references; semantic worker validates known refs,
cycles and same-name update/delete integrity across the full read-only snapshot,
without fetching providers. Root performs known purely structural checks too. Unknown
fields may contain references invisible to today's dialect; retaining them is
possible but proving arbitrary unknown reference semantics is not. Keep current
pinned-dialect behavior; do not promise exhaustive future reference validation.
A future runtime version teaching a formerly opaque field new semantics needs
review/version negotiation before enabling its broker. No capability wildcard
"all future fields safe" is claimed.

### Why opaque proxy fields do not currently change configinspect behavior

At this base, `5gpn/configinspect/Inspect` calls `config.UnmarshalRawConfig`,
then projects controller fields and invokes `route.ValidateManagedConfig`.
`RawConfig.Proxy` is `[]map[string]any`: proxy values are not decoded into
adapter option types and do not run `ParseProxy`. The controller projection uses
only protected top-level `external-controller*`, `secret`, `tls.*` and UI fields.
`ValidateManagedConfig` checks scalar values; it does not load TLS files.
`UnmarshalRawConfig` calls `age.DecryptBytes`, which returns plaintext unchanged
unless the whole input starts with its armor header; broker accepts only one
plain YAML mapping. No node string can turn into that entire document prefix.
This is a source-level call-path result, not syscall-traced certification.

Keep configinspect and file metadata guard unchanged; do not invoke full config
parse to "strengthen" it. For broker itself use the inert protected projection
validator rather than importing the broad runtime constructor graph. Source
changes to RawConfig/custom YAML methods, inspector, startup, installer or CLI
require re-audit. Cross-scope aliases/merges cannot smuggle node data into the
controller projection because they are disallowed. Add regression fixtures with
all path-like proxy keys and assert unchanged inspector output/no extra opens.

## 6. Independent non-root semantic validator

Recommendation: a fixed **systemd-managed non-root validator worker**, e.g.
`5gpn-config-validator.service`, separate UID `fivegpn-validator`, primary group
with only exact runtime-readable assets, no supplementary groups by default.
This is a child process of the service manager, not forked from the potentially
compromised daemon and not a custom root launcher. It satisfies independent
privilege separation while adding one unit/process. If a literal broker-spawned
subprocess is required instead, a fixed audited pre-exec credential/namespace/
capability launcher would be needed; do not build that implicitly.

Internal reverse-connect socket `/run/5gpn-config-validator/validate.sock`:
parent root:fivegpn-validator0750, listener root:fivegpn-validator0660, no daemon
access. **The root broker owns the listening endpoint; the worker connects out.**
Broker on accept checks exact validator UID via kernel SO_PEERCRED; worker on
connect checks peer UID0. Isolated temporary-socket probe on 2026-12-21 with
root listener and client UID/GID65534, supplementary groups cleared, observed
server sees client UID65534 and client sees listener UID0. No units or production
accounts were created. This confirms the primitive/direction, not worker sandbox
or systemd integration. This avoids falsely assuming a root-created activated
listener will present the service UID to its connecting client. Broker verifies
worker build/dialect and one bounded request per worker lifetime; no request
may supply a worker address or process ID. Exact approved UID is exclusive, not
a group-only trust rule. Compromised daemon cannot impersonate the validator.

Systemd starts the fixed non-root validator (not on arbitrary caller command);
it connects to the reverse listener, accepts one job, returns one bounded verdict
and exits. The broker owns the listener lifecycle; systemd orders the validator
after the broker listener is available, and a bounded restart/backoff policy
starts a fresh worker per job. The broker waits only within its deadline and
otherwise fails closed. There is no persistent warm parser state or infinite
restart storm; resource accounting includes restarts. Verify both peercred
directions on actual Linux before ship.
This is not a generic root exec or systemd-control RPC.

Worker identity and sandbox established **before any candidate parsing**:
`User=fivegpn-validator`, `Group=fivegpn-validator`, empty capabilities/ambient,
`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, private devices/
temp, private network, AF_UNIX only, no INET/INET6/NETLINK, no writable config/
backup/lock/socket dir, no access to broker socket, no root CA/ACME/host secrets,
read-only trusted executable/parent dirs. Read-only **minimal root image/mount
allowlist** is required: ProtectSystem=strict alone still permits reading host
files. Fixed approved certificate/provider assets may be mounted RO only if
already available to runtime. System calls exec after startup, socket creation
for external networking, namespace/uid changes and file writes denied; cgroup
CPU/memory/task/FD/output/time caps, no child processes. AF_UNIX alone is not
sufficient: hide all unrelated host Unix sockets. No external services/DNS.

Broker sends bounded immutable baseline, operation/node input and catalog
revision through framed pipe/socket data, not filesystem paths. Worker parses
URI/Base64 and full node mappings with current known protocol dialect, performs
adapter validation and pure reference checks; **not** full `ParseRawConfig`
(provider/rule/global construction is unnecessary). Reply binds baseline hash,
operation, exact normalized-node hash, dialect/build identity and verdict.
Broker recomputes all hashes and AST scope; never accepts a worker-provided
arbitrary file/write/whole candidate. Worker cannot certify different bytes;
broker disconnect/timeout/build mismatch => no commit. Independent validator
avoids trusting a success boolean supplied by the daemon.

Full runtime parsing/apply still happens as existing `fivegpn` after save.
Offline node constructors may spawn internal goroutines or attempt I/O: sandbox
must deny side effects, close adapters, kill bounded worker on timeout; persistent
worker caches/globals are not carried across validation requests (one worker
lifetime per bounded transaction is preferred, using systemd instance policy
reviewed for resource limits). For known current-dialect environment dependencies
(network, writes, or assets outside the approved RO view), choose an implemented
pure schema/reference path
**before invoking a constructor or attempting its prohibited syscall**. Return
an explicit `validation_scope=structural` verdict bound to exact baseline/input/
normalized-node bytes and hashes, operation and dialect/build identity; root
recomputes the bindings and allowed AST delta as for any other verdict. Only
environment-dependent checks are deferred to ordinary unprivileged runtime apply.
Do NOT widen privileges, strip fields, or catch an arbitrary sandbox error and
retry/degrade it into success. Any attempted denied syscall, sandbox failure,
crash, timeout, disconnect, invalid verdict or hash/build mismatch aborts with no
commit; it can never synthesize a structural verdict. If the selected pure path
is not implemented or cannot validate the known schema/references, report an
explicit implementation/compatibility blocker, not acceptance or full accepted-
set coverage. Structural scope preserves field data, not a connectivity guarantee.

## 7. Parser / path / side-effect audit (source findings, not execution proof)

| Path / field family | Observed behavior | Required disposition |
|---|---|---|
| `nodes/import.go` convertStrictLine + validateImportedNodes | Two `adapter.ParseProxy(mapping)` calls | Worker only; root syntax validation must not call these indirectly. |
| `nodes/store.go:validateCandidate` | Sets global home/config, `executor.ParseWithBytes` | Never root broker; split pure transform and persistence API first. |
| `adapter/outbound/ssh.go:NewSsh`, `private-key` | Inline key else Resolve/IsSafePath then `os.ReadFile` | Worker only, minimal RO runtime-readable assets; no root read permission extension. Inline keys/password/passphrase preserved. |
| `component/ca/config.go:GetTLSConfig` -> keypair.go loader; outbound `certificate/private-key` | May Resolve/Stat/ReadFile/LoadX509KeyPair, stable file loader | Worker sandbox; cert strings are not banned or logged. Paths outside runtime-readable approved roots cannot be validated as root. |
| `vmess`/`vless` nested transport, TLS/gRPC/mekya/xhttp; `anytls`, hysteria/tuic/mieru and SS plugin options | Constructors create clients/transports; call closures may dial, some components create background machinery | No root construction; worker offline/syscall limits. Audit dependency constructor behavior in implementation tests, no claim all constructors are inert. |
| `dialer-proxy`, nested `proxy`, providers/use/members | Names affect references, dependency graph and later routing | Preserve; pure known-dialect integrity checks and stale catalog binding, no provider instantiation. |
| `config.ParseRawConfig` -> parseProxies/parseRules/providers | Constructs adapters, providers, rules; comments explicitly describe geodata loading/downloading | Prohibited in root broker/validator path; runtime apply unprivileged. |
| Current configinspect -> RawConfig proxy maps | Data decode, controller-only projection; no proxy constructors | Preserve exact inspector guard; re-audit decoder hooks on upgrade, bounded plain syntax only. |
| Future unknown node field | No meaning to current root AST path; future runtime may assign one | Opaque preservation, pin dialect/build; no promise of future reference or root-consumer safety. |

`certificate` presence is not the restriction; **which process reads which path
with which authority** is. Web secret view remains current authenticated
functionality. Unsupported runtime-only assets can yield validation/reload errors
rather than disappearing from saved YAML. No invented ban on every `path` key:
WebSocket URL paths are not host paths.

### Subsequent privileged consumers: target 0.0.86 inventory and lock coverage

The corrected target is the **0.0.86 evidence checkout**
`/root/.openclaw/workspace/tmp/5gpn-review-evidence-20261220/5gpn-head/install.sh`
(`sha256=f1571d70a416dad127b71c37955b48de28321d24e371c4dee34fd20ab67e9777`,
evidence checkout HEAD `5060f0e70a4a0e5b8ff9b7c630e374a39c95878a`). This is an
evidence artifact, not a production-state assertion.

- `mihomo -t` runs the full parser at seed line **4390**, existing-config line
  **4399**, preservation line **5190**, reset candidate line **5243**, and
  `configure_validate_operator_config` line **9264** (also reached by configure
  revalidation under its node lock). These are root installer paths and can
  interpret a service-influenced proxy field.
- Node list is at **5361**. Root TUI import dry-run/write are **6012/6026**;
  delete is **6074**. Store validation behind the mutating node calls invokes
  full parser logic (listing is inventoried separately, not claimed to construct
  adapters). A later root delete can therefore interpret an opaque node
  previously saved through Web.
- The installer does have real lock coverage: `/run/5gpn/install.lock` is
  acquired by `run_management_with_install_lock` (wrapper around the TUI node
  actions) and by install/configure transactions. The node Store has a separate
  `config.yaml.5gpn-nodes.lock`; installer preparation identifies it at **7858**,
  configure safety/acquire functions start at **9307/9316**, and the actual
  node-lock `flock` is **9345**, with inode checks before/after. Configure calls
  acquire/release at **11400/11416**, while already under installer management
  locking. These locks are useful and must be preserved; this ADR does **not**
  claim that the target has no locking.
- The sufficiency question remains concrete: direct `5gpn-nodes` CLI calls use
  the Store lock but do not inherently acquire `/run/5gpn/install.lock`, while
  full installer publication writes `config.yaml` under the installer lock and
  does not inherently acquire the Store lock. Configure's nested lock path is
  stronger than either standalone path, but all writer combinations and lock
  ordering still need proof. A future implementation must either make every
  writer use one shared transaction lock/library, or establish and test a
  deadlock-free lock ordering plus mutual exclusion for every config writer.
- Existing-config owner rewrite remains present in the target installer; it is
  another coordinated migration concern. No installer edits were made here.

Thus **AST-only broker + unchanged target root installer/CLI remains unsafe as a
system**, despite its existing lock defenses. The issue is both full-parser
authority and whether split locks cover every writer combination, not absence of
all locks.
Required minimal implementation scope (after approval): route every managed
config semantic check to the same non-root worker or execute it with equivalent
sandbox; leave root metadata/AST checks in root; make all writers share lock/CAS;
never root `-t` arbitrary service-influenced proxy values. Source audit must cover
configguard and packaged root scripts, not just this checkout's grep results.
Unknown unsurveyed consumers are an explicit release gate.

This coordinated scope is necessary ordinary safety work for retained CRUD,
not another product questionnaire. It still needs explicit parent authorization
for the separate implementation stage after review; no implementation authority
is granted here. Without it, preserved Web writes cannot safely ship under the
unchanged root consumers. Full YAML editing/secret view must not be removed as
a workaround. **No product reduction is selected by this ADR.**

The independent review report
`/root/.openclaw/workspace/tmp/5gpn-writer-independent-review.md` §9 conditionally
accepts the architecture, not implementation or deployment. Its old installer
path/line inventory in §9.4A is historical evidence, superseded for this target
by the SHA-pinned inventory above. Its §9.5 questions are resolved in scope here:
coordinated safety fixes are necessary later implementation work, and fallback
remains historical leaf-only with no DIRECT change. The review itself is not
rewritten or represented as approval of these later edits.

## 8. Files, transaction and root inspector contract

Fixed config `/etc/5gpn/mihomo/config.yaml`; fixed sibling lock reused/refactored
from `config.yaml.5gpn-nodes.lock`; fixed backup prefix and random exclusive suffix.
No request path arguments. All ancestors verified trusted/no symlink. Existing
root:fivegpn 3770 directory contains daemon state: service may precreate names,
but cannot replace root-owned entries through sticky rules; broker must use
exclusive temps and verify **every** lock/backup/target before opening. Do not
assume group-writable directory means every entry is trusted. Existing service-
owned lock requires explicit quiesced root migration; never open/chown blindly.

Transaction:

1. Secure dirfd walk (`openat` nofollow each component), root owner/expected
   group/mode/no unexpected ACL; target regular/single-link root:fivegpn0640,
   bounded size, nofollow, compare inode/path before and after open/read.
2. Acquire persistent verified root-owned nofollow single-link flock; every
   CLI/installer/root writer uses same lock or is stopped/quiesced. Under lock
   re-read exact bytes and CAS requested revision, never use pre-lock snapshot.
3. Root inert AST transform + allowed delta, independent worker validation bound
   to baseline and exact normalized-node bytes, candidate hash. Recheck revision/
   inode/metadata and worker dialect immediately before publication.
4. Exclusive nofollow staged backup/candidate under fixed dirfd; initial0600,
   root ownership, final root:fivegpn0640, single-link/regular; checked writes,
   fchown/fchmod/fsync, readback hashes/AST proof. Reserve unique backup, never
   overwrite attacker entry. Backup root:fivegpn0640, retention proposed last 10
   generations, byte quota 160MiB plus active candidate; cleanup only broker-
   verified regular root-owned entries under fixed prefix, never links.
5. Atomic same-directory rename to fixed config, directory fsync, nofollow
   metadata/hash readback and unchanged protected controller projection.
   Distinguish write_failed pre-publication from commit_unknown post-rename
   fsync/readback ambiguity. No blind automatic rollback. Backups never imply
   reload success. Preserve previous known-good revision for operator recovery.

Current node revision is full SHA-256; fallback API currently uses the first
16 SHA bytes, not the same public token format. **Preserve public formats**:
root internally uses full hashes; fallback requests check its existing 32-hex
baseline token under lock and return same shape, node requests use 64-hex tokens.
Protocol labels revision kind per op; don't silently change clients. Future
unified revision is an explicitly versioned compatibility change.

Root broker sandbox: root process, no ambient caps, `NoNewPrivileges`, minimal
capability set proven sufficient for exact owner/mode operations; starting with
empty bounding set may prevent changing group unless required group membership
is configured. Do not claim root UID bypasses all DAC after dropping capabilities.
Use primary `fivegpn` GID or narrowly required capability after testing, no broad
CAP_DAC_OVERRIDE/CAP_CHOWN assumption. `ProtectSystem=strict`, exact RW config
tree exception, private temp/devices/network, AF_UNIX only, hide unrelated sockets,
home/root secrets, protect kernel/cgroups/proc, resource limits, no subprocess/
exec from requests. Only root-binary/unit trusted admin controls service startup.
Root helper never loads CA keys or arbitrary existing providers. Installer
must inspect/preserve current config/unit/account state before future changes.

## 9. Save/live state, disconnect/retry/crash behavior

Broker response has `saved_revision`, never runtime-live success. Daemon applies
that exact saved bytes as its ordinary unprivileged process, reports separate
`runtime_revision`/`reload_failed`. Before success, confirm readback still equals
saved revision; a concurrent newer commit is not silently called applied.
Existing HTTP shape may add explicit state fields; preserve node Config/fallback
field contracts. No root reload/restart/command RPC.

- Validation/CAS failure: no disk change; return conflict or validation error.
- Durable save + runtime apply success: saved/live equal, report both.
- Save success + apply failure: saved new/live old or unknown, report pending/
  reload_failed; no automatic root rollback racing another writer.
- Disconnect/timeout/broker crash pre/post rename: caller reads current revision
  before retry. Preview candidate hash + baseline identifies already-saved
  candidate; otherwise current revision conflict. Never resubmit blindly.
- Rename occurred but fsync/verification failed: `commit_unknown`, old/new hashes,
  health event and operator recovery; not "saved=false". Restart inspects
  committed file/backup; do not replay arbitrary stale temp files.
- Daemon crash after save: restart loads disk unprivileged; failed start remains
  visible, known backup available to explicit root recovery. Worker crash/timeout
  before commit fails closed and releases lock/resources.

## 10. Upgrade negotiation, migration and rollback (future only)

Broker+worker pin protocol, AST policy, semantic dialect/build ID. Unknown major
version/build mismatch or worker unavailable => writes disabled with actionable
error, never fall back to old direct writer/sudo/chown. Current UI node/fallback
HTTP routes remain; direct persistent API writer paths replaced, not left as an
alternate permission bypass. Local CLI shares pure core+worker+lock even as root.

Future operator-reviewed transaction: backup verified config/metadata and binaries;
quiesce daemon, broker, root CLI/installer writes; establish trusted fixed accounts,
directories, lock and systemd units without permissive window; verify sockets and
negative auth; validate retained config via non-root worker; start daemon under
existing unprivileged unit; enable Web writes only after staged save/live/error/
rollback tests. Credential view unchanged for existing management auth.

Rollback stops broker/worker/socket and quiesces writers first. Root restores a
specific verified root-owned known-good backup using secure atomic/fsynced save,
checks inspector metadata/controller facts and old **unprivileged** compatibility,
then restarts approved old daemon. Ambiguous restore keeps it stopped for operator.
Do not revert to old root full-parse scripts on service-influenced content; if old
scripts cannot safely consume it, rollback requires maintenance and audited
config. Preserve evidence/backups. No `chown -R`, blanket writable YAML, root
runtime, generic sudo bridge or silent service restart.

## 11. Executable acceptance / negative test plan for independent reviewer

These are future test requirements, **not tests executed by this docs change**.

1. DAC/auth: temp root:service0750/socket0660 -> service connects;0700 fails;
   root/wrongUID/sameGroup deny despite socket permission; exact serviceUID
   succeeds; reassigned UID/NSS failure/forged JSON ID rejected. Verify actual
   peercred for activated listener and chosen worker transport; any discrepancy
   blocks implementation rather than bypassing auth.
2. Transport: forged/truncated/zero/oversized length, UTF-8, duplicate JSON keys,
   unknown controls/version/op, nested/deep YAML, huge scalar/nodes, slowloris,
   double frame, queue/output/memory exhaustion; bounded rejection, no file change.
3. Scope: attempt top-level secret/listener/provider/rules/TLS override inside
   import/update; extra wrapper keys; alias/merge/tag/duplicate-key injection,
   `name` with punctuation/newline; root AST proof rejects escaping scope. Fallback
   groups/DIRECT/REJECT/GLOBAL invalid, leaf accepted. Earlier
   guards and MATCH suffix preserved. Existing `group` and revision lengths stable.
4. Full edit compatibility corpus: every currently accepted static proxy type,
   inline password/UUID/private key, file-backed cert/key runtime-readable paths,
   WS/gRPC/xhttp/plugin nested fields, `dialer-proxy`, provider references and
   unknown keys survive list->edit->save->list; old unchanged node subtree exact
   tag/value equality. Authorized API still sees Config/credentials, unauthorized
   API/logs/metrics never do. Existing prohibited virtual-network types and h2mux
   remain prohibited. Explicit unknown-reference/dialect limitations tested.
5. Root side effects: syscall trace root broker/inspector with canary private
   paths, URLs, certificate/private-key/provider/plugin fields: no candidate-
   selected open, exec, DNS/connect, adapter/provider/rule init, TLS parse.
   Full root CLI/installer upgrade paths use worker; test previously root `-t`
   sites and deleting an unrelated node while malicious field remains present.
6. Worker: assert UID/GID/groups/caps/NNP before input, RO minimal mounts, no host
   secrets/unrelated sockets/broker endpoint; no INET/NETLINK/exec/write even when
   constructor requests them. Kill/hang/malformed verdict/hash substitution/
   build mismatch -> no root commit. Known environment dependency must select
   pure schema/reference before any prohibited syscall; bound explicit structural
   verdict may commit only after root delta/CAS checks. Inject arbitrary sandbox
   denial/timeout and assert no downgrade/retry-to-success. Missing pure path is
   explicit blocker. Worker isolated lifecycle and cgroup limits.
7. References: same-name update/delete against dialer-proxy/nested proxy/group/provider
   dependencies and static rules; cycles/stale live catalog rejected without
   fetching anything. Rename is rejected with bytes/revision unchanged; update
   membership is identical. Import/delete may only mechanically append/remove
   exact names at `Proxies.proxies`; all other group fields/order stay equal.
   Unknown pinned-dialect field retained, future dialect
   mismatch blocks upgrade pending audit rather than asserting universal safety.
8. File safety: symlink/hardlink/FIFO/device, unsafe owner/mode/group/ACL, ancestor
   swap, service-created lock/temp/backup, sticky/setgid change, inode race;
   reject with original untouched. Temp exclusive, final root0640/nlink1.
9. Failpoints at lock/read/validate/temp/write/ownership/fsync/backup/rename/dir
   fsync/readback; concurrent node/fallback/CLI/install => one CAS winner, no
   lost update. Disk full/EROFS/EIO/SIGKILL/power loss -> old/new verified or
   explicit commit_unknown, never fake rollback or replay stale temps.
10. Save/apply/disconnect matrix above, old/new public revision formats, broker
    absent -> no direct-writer fallback; exact systemd units `verify`/sandbox
    tests on supported distro; install/rollback in disposable environment first.

## 12. Bounded implementation scope; no repeated product decision

**Recommended implementable architecture:** root inert AST+secure transaction;
independent non-root systemd worker; full node dialect/secret view preserved;
all later root consumers moved to non-root semantic validation; fixed API and
per-op legacy revision formats; save and live separate. No generic root executor.

The retained Web CRUD requirement necessarily includes coordinated installer/
root-CLI safety changes in the later implementation branch. This is ordinary
secure implementation scope, not a new user-facing product choice to repeat.
Independent review may approve, reject or narrow the implementation plan; until
it does, no code is authorized by this design-only lane. If that scope is not
approved, the result is explicitly "no safe preserved Web-write deployment"
under unchanged root consumers; do not silently remove full YAML or the
authorized secret view.

No fallback product decision is open in this ADR: retain the historical
**leaf-only** contract, reject DIRECT/selectors/groups, and keep the JSON
   `group` field. DNS DIRECT is a separate already-approved routing behavior and
   does not authorize a fallback API change.

The validator unit/process, reverse-channel peercred, offline/structural
validation scope, syntax/resource caps, backup policy, and alias/merge fail-
closed behavior are the recommended implementation boundary and release gates,
not additional product choices or reasons to keep redrafting. Compatibility
fixtures may tune numeric limits, but cannot silently strip fields or broaden
root authority. No blanket credential ban is proposed. Migration planning is
owned by the separately reviewed offline planner and is not duplicated here.

Reverse-channel peercred verification, full packaged root-consumer inventory,
and isolation tests remain implementation proof gates, not new product choices.
After independent review, a separate authorized implementation task may proceed.
No deployment readiness or production isolation is established by this ADR.
