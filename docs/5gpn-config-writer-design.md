# ADR: Privileged typed config-writer broker for preserved Web CRUD

- Status: **design proposal only; not approved for implementation**
- Date: 2026-12-20
- Base reviewed: `6d238fc4529b92f4381f3ec6909481a7df63f5ef`
- Scope: preserve node CRUD/edit + fallback Web APIs while retaining root-owned,
  non-group/other-writable host YAML and root-only host inspector.
- Explicit non-scope: root shell/exec service, arbitrary file writer, config
  replacement API, package installer, migration executable, daemon reload/
  control API command, deployment or permission changes on a live host.

## Context / decision

The parent reports the operator agreed to retain Web CRUD but asked for strict
mechanism design first. Existing measured DAC evidence shows an ordinary service
UID cannot `chown` a staged candidate to root or rename over root-owned YAML in
the existing sticky setgid config directory. Opening the original for writing
also fails. Removing sticky permits replacing it with service-owned content and
thus breaks root inspector. `CAP_NET_BIND_SERVICE`, directory ownership, systemd
`ReadWritePaths`, and setgid are not authority to chown root files. No safe
in-process trick can satisfy all three properties.

**Proposed, pending separate review:** a tiny fixed-purpose root broker on a
filesystem Unix stream socket. It accepts one bounded versioned JSON request per
connection from exactly the current `fivegpn` service UID checked against
trusted local account resolution and kernel `SO_PEERCRED`. It implements a
closed enum of preview/import/update/delete/list/fallback get/set operations
only. It has no generic method dispatch, no command/path argument, no YAML file
write operation, no secret/listener/controller/credential patch, and no caller
selected file.

The existing `5gpn/nodes.Store`, YAML projection/validation and durable
node-transaction helper are reused/refactored behind a narrow library API, not
spawned as `5gpn-nodes` with caller-supplied flags. The existing root CLI stays
for deliberate local operator use but is not the broker transport. The broker
must independently apply strict root config inspection and security checks;
peer authorization is necessary but not sufficient. Do not rely on a request
having come from the web API.

The current store generates a whole document from a YAML AST and validates via
`executor.ParseWithBytes`. It preserves untouched AST features but serializes
them. That is not an adequate privileged parser policy by itself. `NodeView.Config`
is full YAML and may contain arbitrary adapter properties. Outbound adapter
options include private-key/certificate fields and file references. Some proxy
features refer to providers/groups/other nodes. `adapter.ParseProxy` validation
can decode a static node; it does not prove that all path-bearing fields are
safe, that configuration references remain safe, or that privileged parsing is
side-effect-free. The node editor therefore cannot receive a generic `config`
YAML write authority at root based on current DTO validation alone.

## Lightweight solutions preflight

1. **Existing local root node helper:** `5gpn/nodes` + `5gpn-nodes` is a usable
   domain library/one-shot local CLI. It already has strict imported-node
   validation, revision CAS, flock, no-follow/single-link checks, backup and
   fsync/atomic rename. Its store is reusable, but its CLI accepts a file path
   for an explicitly local operator and is not a safe socket protocol. The
   store currently preserves every accepted proxy YAML field/bytes in `NodeView`
   and full config, so root broker integration needs new field/side-effect
   constraints and parser sandboxing before delegating edits.
2. **Fallback:** `5gpn/api/fallback.go` changes the last `MATCH` target, but its
   old persistence uses `ReadFile/Stat`, nonexclusive backup write, best-effort
   chown, tmp+rename without CAS lock, no-follow/single-link, staged fsync or
   directory fsync. It is not reusable as privileged persistence. Reuse the
   terminal-MATCH AST transform; place it behind the same root lock, root
   inspector, strict allowed-diff validation and hardened persistence library.
3. **systemd socket:** no existing 5gpn AF_UNIX socket/peercred writer or generic
   `SO_PEERCRED` framework exists in this repository/unit tree. The local
   systemd 257 man pages confirm filesystem `ListenStream`, `SocketUser`,
   `SocketGroup`, `SocketMode`, and `Accept=no` listener activation are
   supported. `SO_PEERCRED` is available through the pinned `x/sys/unix` Linux
   API. `Accept=no` is recommended for a single daemon handling bounded accepted
   connections; `Accept=yes` creates a template instance per connection and is
   not recommended for a new daemon. Socket activation is only transport/lifecycle
   plumbing; it does NOT replace credential validation in the process.
4. **Why not another root architecture:** rootImmutableBase + service-owned
   overlay would require a new effective-config parser/merger, conflict detection
   with root CLI/installer writes, merged revisions, secrets and fallback split,
   inspection semantics, crash recovery and migration. It broadens runtime read
   logic and duplicates YAML formats. It is a valid option if opaque proxy fields
   must remain arbitrary, but is more invasive than a typed broker and requires
   operator choice. Do not implement both.
5. No paid or external broker/library is needed. Existing Go YAML parser,
   `x/sys/unix`, node domain library and systemd socket activation suffice. The
   new trust boundary and operation contract would be custom product code, so
   require peer/security review rather than claiming dependency reuse makes it
   safe.

## Threat model and hard precondition

The broker's principal is a compromised or malicious `fivegpn` process, not
merely an honest web handler with malformed fields. This matters because it
already executes as a network-facing daemon and can attempt arbitrary socket
requests. The `fivegpn` account is trusted only as a distinct local service
principal, **not** as root.

A credential leak through the website (XSS), API bearer secret, control UI,
CSRF, or compromised daemon lets an attacker exercise exactly the broker's
allowed operations. This ADR's socket adds no independent human authorization:
origin/web session auth and CSRF policy still matter. Broker mutation authority
must be limited to audited safe configuration changes. If arbitrary accepted
proxy bytes can cause code execution, file disclosure, unsafe root-side network
requests or writes, this design is rejected.

Pre-implementation proof gate: run an exact binary/parser audit and adversarial
fixtures for every permitted static proxy type, every accepted nested field,
file/URL/provider reference, YAML anchor, alias and merge key; determine if
parse/validation itself reads files or starts provider goroutines / dials. Run
root parsing in a systemd sandbox with no network AF_INET/AF_INET6/AF_NETLINK,
private temp, read-only host root, no credentials, no providers enabled, no
listeners, no hooks, no arbitrary executable, and only narrowly needed config
read plus fixed root write directory. If exact validation needs network or
arbitrary host file reads, do not simply widen sandbox. Reconsider DTO/overlay or
abandon the broker. Parsing all global providers or applying a config in root
is prohibited.

## Socket and authorization protocol

### Fixed endpoint and lifecycle

Proposed socket: `/run/5gpn/config-writer.sock`, parent `/run/5gpn` created as
root-owned mode 0700 (or a carefully justified 0750). Socket owned `root:fivegpn`,
mode `0660`, no symlink or preexisting unknown inode. Root `.socket` uses only
fixed `ListenStream`, `SocketUser=root`, `SocketGroup=fivegpn`, `SocketMode=0660`,
`Accept=no`, rate/queue limits; no TCP or inherited network socket. Service
verifies activation fd type, family, socket inode/path, and accepts only AF_UNIX
stream. If the listener is created directly instead of systemd-activated, the
same root dir, umask, unlink/no-follow/race-safe creation and metadata checks are
required; never bind an attacker-controlled path.

For every accepted connection, before reading the request, call Linux
`GetsockoptUcred(fd, SOL_SOCKET, SO_PEERCRED)` and compare **kernel peer UID** to
the numeric UID obtained at broker start from trusted NSS account `fivegpn`.
Require exact configured service account and a valid stable UID. Do not trust
claimed JSON UID, supplementary group or socket filesystem access alone. Check
peer PID only for bounded audit diagnostics, not as authorization. Ensure the
UID cannot be reused by unrelated accounts through installer identity exclusivity
and fail closed if the account mapping changes/disappears; restart broker to
refresh identity, never accept a request on mismatch. Broker must not have its
socket FD leaked/duplicated to untrusted children. Root socket ACLs are not an
alternate auth path. A systemd-delivered listener plus chmod is not an
`SO_PEERCRED` check.

At most one request then response per accepted stream. Frame with 4-byte
big-endian length (rather than reading unbounded JSON to EOF); reject 0 or >1 MiB
before allocation, read exact frame, reject trailing bytes/additional request,
unknown fields/version/op, duplicate JSON keys, invalid UTF-8, excessive string
or array lengths, and trailing JSON. Set read/write deadlines (proposed 10s per
request, hard 30s whole connection), bounded concurrent requests/queue (proposed
4 in flight, 16 queued; overflow refuse/busy), bounded per-peer rate (proposed
30 requests/min, burst 10). No caller-controlled timeout or path. Response has
fixed envelope `{version,ok,code,message?,revision?,result?}`; cap egress (proposed
1 MiB), redact parser paths/secrets, and return no panic/trace/path details.
Request-level `preview` may take longer but still obeys deadline and parser
sandbox. No streaming import chunks. Atomic request is one operation.

JSON schema is closed:

- `list {}`: safe node projection and raw revision; must not return raw secret,
  credentials or generic whole config. Current NodeView.Config is therefore not
  sent over RPC until a safe projection is designed.
- `preview {revision,content}`: max existing 1 MiB input. Validate as static-node
  import using audited DTO allowlist; return proposed names/types, sanitized
  server/port and candidate revision, never a full secret-bearing candidate.
- `import {revision,content}`: same content restrictions, revision CAS.
- `update {revision,name,node}`: fixed current node name + exact typed node
  fields. Never arbitrary full YAML. Must preserve existing accepted fields or
  reject unsupported unsafe types explicitly; do not silently discard options.
- `delete {revision,name}`: exact name + revision CAS; reference integrity
  (dialer-proxy, providers and any other references) must be exhaustive.
- `fallback.get {}` and `fallback.set {revision,group}`: set can only replace
  the terminal `MATCH` adapter with DIRECT/one existing permitted selectable
  group according to UI semantics. No insertion/deletion/reordering of other
  rules; no alternate rule file/list or text payload.

No generic JSON patch, path, YAML, command, flags, environment, config root,
secret, listener, provider, rule body, executable, socket name, symlink target,
backup name or override field. Unknown fields and duplicate keys are fatal.

### Node field allowlist is not yet complete (blocking sub-design item)

The current frontend sends `NodeView.Config`, and the store preserves arbitrary
valid proxy type option YAML: credentials, certificates/private keys, `dialer-proxy`,
proxy-provider/group references, TLS/transport nested objects and protocol-specific
extensions. Broker caller is the daemon and can send more than the browser's
current UI, so an API-layer form restriction alone is insufficient. Whole-node
validation by `adapter.ParseProxy` is not a side-effect audit. Rejecting an
allowed property on update can break editing existing entries; stripping it is
not acceptable.

Before implementation, inventory every proxy type and all options that are safe
for privileged parse and persistent state. Preserve full existing node data
internally by semantic diff of old and candidate AST: changes must touch only
the exact node projection and one Proxies membership list; untouched YAML,
credentials and extensions must remain byte/semantic-equivalent under the
chosen canonical encoder. Restrict type set/fields or route privileged parsing
through the no-network sandbox. For path-like keys, decide field-by-field:
server `path` may be protocol URL path while cert/key fields are host filesystem
paths. Do not apply a naive ban on key names. Safer initial policy may forbid
all file-backed cert/key/auth types from CRUD until a separate safe path root is
defined, but that changes previously accepted proxy types and needs explicit
operator product agreement. A narrower DTO must be generated/hand-reviewed per
stable protocol, and compatibility tests must state what users can no longer
import/edit. This ADR intentionally does not claim that proxylist-only structural
diff alone makes root `adapter.ParseProxy` safe.

Provider/group definitions are never written by RPC. Existing providers stay
untouched. Candidate full config parse must not fetch or start any provider,
open file-bearing provider paths outside an approved root, run executable/plugin
hooks, bind listeners, or apply a config as root. Ensure a proxy field cannot
reference an attacker-chosen proxy/provider/file to induce privileged behavior.
Where current parser cannot validate dry-run without such side effects, move
validation to the unprivileged daemon with shared pure parsing and have root
broker perform only safe structural/reference checks; broker must not instantiate
remote adapters. Candidate runtime config load is already done by unprivileged
mihomo after commit.

## Fixed filesystem and locking contract

Broker internal paths are compile-time constants only; never derived from a
request/config field. On each request/transaction:

1. Open fixed config directory via no-follow directory fd; verify canonical
   expected path, root UID, exact expected `fivegpn` GID/mode and no symlink.
   Verify `config.yaml` regular, no symlink, link count 1, owner UID 0, group
   expected service group, mode 0640 (or stricter), bounded regular size and
   root inspector-v2 metadata rules. Recheck inode/path/metadata after opening.
2. One service group-wide persistent flock opened `O_NOFOLLOW|O_CLOEXEC` with
   `O_CREAT|O_EXCL` when new; verify root/group/mode 0640, nlink 1 and same
   inode/path after lock. Broker process itself owns lock; no tmp lock file
   removal race. The unprivileged daemon must **not** open or own the lock.
   Existing offline root CLI and installer must use this same lock/refactor or
   stop writes while broker runs. Otherwise CLI/installer bypass the broker's
   mutex and CAS TOCTOU; revision alone cannot serialize a compare-then-rename
   against another root writer. Coordinate broker/CLI/installer drain before
   upgrading; no overlapping old writer.
3. Under the lock, securely read current raw config and verify its requested
   full SHA-256 revision. Parse exactly one bounded YAML doc, reject duplicate
   keys, anchors/aliases/merge keys in touched scopes, malformed tag shapes,
   duplicate node names and dangling references. Verify allowed-diff invariant
   on a deep copy before writing. `fallback.set` modifies only terminal MATCH
   scalar adapter. Node operations modify only proxies sequence and Proxies
   member sequence, with reference integrity across every proxy/provider/rule
   field documented by current Mihomo parser.
4. Stage backup and candidate with `openat` under fixed dirfd, `O_CREAT|O_EXCL|
   O_NOFOLLOW|O_CLOEXEC`, mode 0600 while staging, root owner and expected group;
   regular/single-link checks, bounded writes, fchown root/group, chmod final
   exact mode, file fsync, readback/hash+parse/diff verification. Candidate's
   validation must satisfy the no-network/root-parser gate above. Publish dated
   immutable backup with fixed prefix/capped retention only after operator
   retention decision. Backup should be root:root or root:service 0640 according
   to defined recovery/read visibility; UI cannot choose/delete it. No overwrite
   of an existing backup path; reserve unique random suffix with `O_EXCL`.
5. Re-open/recheck live config identity and full revision immediately before
   rename. `renameat` staged file over fixed `config.yaml` within same directory;
   fsync directory; open final path no-follow and verify root metadata, nlink,
   exact content revision and reparse/diff. A crash or fsync/readback ambiguity
   is an explicit `commit_unknown` result and critical broker health event, not
   a claim of rollback/success. Preserve last committed backup for manual root
   recovery. Never silently chown an unexpected original or overwrite unsafe
   inode.
6. Final fsync failure after successful rename cannot promise previous file
   was not installed. Return `commit_unknown` with old/new revision and durable
   recovery backup marker; do not blindly retry RPC. A new request first reads
   state with current revision. File/dir fsync order and platform filesystem
   guarantees must be tested on supported deployment filesystem. Symlink,
   hardlink, rename-race or owner/mode change aborts before replacing target.

Strict root inspector must approve the final same root-owned file. The broker
must not weaken `configinspect`; ideally share a read-only safe-file-open/parser
library so it cannot drift. Its own sandbox may need writes to fixed
`/etc/5gpn/mihomo` despite daemon's `ProtectSystem=strict`; grant only that path,
not `/etc`, home, `/run` broadly, shell config, cert/CA tree or app assets.

## Save, live apply and consistency

Existing API writes disk then calls `applyCurrentConfig` in-process and returns
500 if reload fails, leaving saved config changed. A broker cannot safely invoke
a root reload or privileged command, and systemd restart is not part of the
RPC. Proposed protocol response distinguishes:

- `saved_revision`: broker has durably atomically saved and verified YAML.
- `runtime_revision`: only daemon reports it after *unprivileged* parse/apply
  success. Broker never claims it.

Sequence: daemon asks broker preview/commit at expected revision; broker returns
`saved_revision` only after durable commit. Daemon then reads that exact raw
revision, parses/applies with normal unprivileged executor. If apply succeeds,
UI receives both revisions equal. If it fails, UI receives `saved=true`,
`runtime_revision=old/unknown`, explicit `reload_failed`, and current saved
revision; do **not** roll disk back automatically because a changed configuration
may contain deliberate secrets/options and another client could have committed
since. Preserve prior known-good backup; operator corrects or restores with a
separate exact root-reviewed action. The API must not send a second commit on
network timeout: query/read current revision first, return already-saved result
if candidate hash matches, otherwise conflict.

Cross-client CAS must cover all writers: broker node and fallback ops, CLI, shell
installer/reseed, startup update. Root CLI should call the same transaction
library and flock; installer runs only while daemon and broker are quiesced or
uses root-owned lock. Existing API stale revision is preserved as 409.

## systemd privilege and sandbox sketch (not unit-ready)

Two small system units and one target:

- `fivegpn-config-writer.socket`: fixed AF_UNIX stream only; root-owned
  `/run/5gpn`; socket root:fivegpn 0660; bounded backlog; `Accept=no`; no IP
  listener; no service UID execution; restart-safe stale inode handling.
- `fivegpn-config-writer.service`: dedicated root process, `User=root`,
  `Group=root`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` if code
  can do path operations as root without capabilities, no AmbientCapabilities,
  `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
  `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `ProtectKernelTunables=yes`,
  `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`,
  `RestrictSUIDSGID=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `LockPersonality=yes`.
  `ReadOnlyPaths=/etc/5gpn/mihomo` plus exact `ReadWritePaths=/etc/5gpn/mihomo`
  (systemd overlapping mount exception must be reviewed on actual 259.9); access
  only required `/run/5gpn` socket activation fd. No network, no `Exec*` escape,
  no root CLI subprocess, no cert/CA/home/provider path write. Resource limits:
  small `MemoryMax`, `TasksMax`, `CPUQuota`, `LimitNOFILE`, `RuntimeMaxSec` per
  service run, `StartLimit*`, bounded socket concurrency and kill timeout.
- Mihomo remains `fivegpn`, retains CAP_NET_BIND_SERVICE only and no socket
  listen outside AF_UNIX additions that are already needed. It can connect to
  exactly this fixed socket; ReadWritePaths does not grant the config writer's
  authority. Broker cannot control the daemon or arbitrary systemd unit.

User/GID lifecycle: installer must verify fivegpn account is exclusive, UID is
stable and group identity recorded, verify the fixed socket and parent after
activation; fail closed on collisions, aliases or group/account reconciliation.
Broker resolves UID from trusted OS account database at startup and checks
`SO_PEERCRED` every connection. Restart/service-manager ownership must not be
changed by the requesting daemon.

Unit names, service UID/group access, socket mode, rate limits, retention,
resource caps and actual systemd mount combinations require operator/security
review and `systemd-analyze verify` in a future implementation change. Parent
reported OS/systemd 259.9; do not infer its live host state from this design.

## Error model

Closed codes: `invalid_request`, `unauthenticated_peer`, `too_large`, `busy`,
`revision_conflict(current_revision)`, `config_unsafe`, `unsupported_field`,
`dangling_reference`, `validation_failed`, `write_failed`, `commit_unknown`,
`saved_reload_pending`. Never include raw input, credentials, secret YAML or
private paths in wire errors/logs. Log fixed operation ID, peer UID, request
nonce, old/new content hashes and result code only. Nonces are bounded and not
an authorization factor. Never return a filesystem path to the web client.

## Broker abuse / malicious proxy contents

An authorized proxy definition can direct the low-privilege daemon to arbitrary
network targets and potentially localhost/private/metadata endpoints; this is
partly intended user routing power, but must not become a root operation. Root
validation must not dial the proxy's `server`, resolve it using root networking,
fetch URLs/providers, run `dialer-proxy`, open a user-provided certificate/key,
write outside the config directory or load a root-level plugin. Broker gets no
network, host provider files read-only unless exact required fixed references
are explicitly audited. The runtime daemon remains subject to its own outbound
safety and private guard. A root parse/schema library that opens `certificate`
paths can disclose root-readable file contents through errors/timing even with
no network; therefore field/path analysis and sandbox tests are a release gate.
Never accept arbitrary `proxy-providers`, executable hooks, listener fragments,
TLS server blocks, rules, secrets, paths or mihomo root flags over the broker.

Broker request can delete a node referenced from a provider or any unsupported
place; reference analysis must be complete and conservative. Unknown reference
field or YAML construct means reject delete/update rather than guess. Full
proxy config potentially includes secrets: avoid logging, echoing, metrics labels,
crash dumps and RPC response. Core dumps should be disabled. The daemon already
has runtime access to config for normal operation; this design does not authorize
new operator secrets to leave the root broker.

## Migration and rollback

Not an automatic schema/installer migration. Future installer/operator transaction:

1. Back up original config and metadata as existing documented host backup
   procedure; record raw SHA-256, owner/group/mode/nlink and current runtime
   revision. No upgrade if unsafe metadata, collision or active ambiguous write.
2. Stop/quiesce old daemon and all old CLI/installer writers before creating
   shared-lock semantics. Install broker/root unit and fixed socket ownership;
   never expose a permissive window. If Web CRUD must remain continuously
   available, plan maintenance window rather than chmod/chown live YAML.
3. Verify broker peer UID and auth denial with root/other UID, inspect original
   root YAML before and after no-op list/preview, compare exact content hash,
   mode, owner and mtime. Restore active daemon under existing unit; confirm
   listener, DNS/extension runtime and cgroup gates independently.
4. Exercise one controlled staging copy: preview -> stale CAS -> valid node
   commit -> fallback commit -> runtime reload failure -> restart -> backed-up
   restoration and fsync/crash failpoints. Do not test destructive import on
   active production config. Record both saved and runtime revisions.
5. Enable Web writes only after independent reviewer approval, negative tests,
   package SBOM/build provenance, unit verify and installer rollback test.

Rollback stops socket and broker first, quiesces the daemon, then uses the saved
root-owned verified backup + exact known revision via existing root procedure;
never ask the service to roll back privileged YAML. Revalidate root inspector,
mode, owner, references, config parse and old binary compatibility before restart.
If restore rename/fsync outcome is ambiguous, keep service stopped and escalate
to operator. Remove socket/service in reverse only after confirming no new writer
or lock state; retain audit log and backups per policy. No `chown -R`, blind copy,
old-schema relabel or surprise service restart.

## Negative/security test matrix required before implementation approval

### Peer and transport

- root, unrelated local UID, unknown UID, same group wrong UID: denied before
  bytes read; exact configured `fivegpn` only accepts.
- UID reassigned/deleted between boot and connection, group membership changed,
  missing NSS entry, supplied forged UID/PID: fail closed / ignore claims.
- attacker precreates socket regular file/symlink/wrong inode/dir/mode; stale
  socket; namespace/path alias; broker descriptor leak; wrong family/listener;
  systemd fd absent/extra: broker refuses start or connection.
- fragmented length, zero/oversized length, truncated frame, slowloris, second
  request/trailing bytes, duplicate JSON keys, unknown field/op/version, invalid
  UTF-8, huge string/array/deep JSON, output explosion, panic, concurrent burst
  and queue exhaustion: bounded rejection, no lock leak or partial file.
- TCP/IPv4/IPv6/capability bypass path not bound; AF_UNIX is the only endpoint.

### Typed authority

- arbitrary path/config/root/command/flags/env/secret/listener/provider/rules/
  hook/key or generic patch field, duplicate node names, proxy group injection,
  reserved name, unsupported type, nested unknown key/alias/merge: reject.
- import with path fields, certificate/key/passphrase, file-backed auth, URL or
  provider reference, dialer-proxy, nested `proxy`, exec/plugin/hook-like values:
  each explicitly either allowed under audited inert field policy, or rejected;
  never silently strip or rewrite a valid property. Malicious daemon request
  tests call broker directly, not only Web API DTO validators.
- root parser offline: assert no DNS, connect, `openat` outside approved read
  tree, provider goroutine, HTTP fetch, listener, executable, netlink, secret
  echo or root-only cert read. Test public/private URLs, localhost and IP-literal
  proxy servers, path traversal, absolute paths, symlinked cert/provider targets.
- update/delete preserves credential and optional protocol fields; output/logs
  redact secret; Proxies membership/reference CAS. Reject unknown references;
  test `dialer-proxy`, group/provider membership and references across all
  top-level paths, anchors/aliases/merged maps/duplicate keys.
- fallback set allows only existing safe final target (exact allowed target types
  agreed), changes only terminal MATCH, rejects missing/multiple terminal MATCH,
  parser alias/duplicate key, and cannot replace earlier guards.

### Persistence and concurrency

- wrong original owner/group/mode/nlink/type; FIFO/device/symlink/hardlink;
  directory symlink/replacement; lock symlink/hardlink/wrong owner; target or
  lock inode swap between check/rename: no target modification.
- stale SHA from daemon/root CLI/fallback/installer; two simultaneous CRUDs;
  root CLI vs broker and updater vs broker: one CAS winner, no lost update; all
  writers share the exact same flock contract.
- failpoint after temp create/write/fchmod/fchown/fsync/backup publish/backup
  fsync/recheck/rename/dir fsync/final readback: old or new file verifiable,
  root owner/mode/nlink preserved, backup retention explained; ambiguous post-
  rename error reports commit_unknown and retry cannot duplicate blindly.
- config owner changed, sticky/setgid changed, write disk full/read-only, fsync
  EIO, process kill/power loss at each point; transaction state and recovery
  contain no path traversal or service-owned replacement.
- web auth/CSRF/authenticated XSS escalation considered; one authorized malicious
  daemon can only invoke typed operation restrictions, not general root methods.

### Runtime consistency and migration

- save succeeds + apply succeeds; save succeeds + parse/apply fails; service dies
  between save/apply/reply; broker dies/timeout pre/post rename; candidate saved
  but response lost; external root edit before retry. UI reports saved revision
  separate from live; CAS prevents blind retry and stale cache.
- broker restart, socket activation, account reconciliation, daemon upgrade/
  rollback and lock ownership. Old broker absent/nonresponsive fails Web write
  closed; list/preview behavior and operator error prompt are defined.
- systemd unit `verify`, `security`, syscall/address families, mount writes,
  capability set, process/resource limits, no network. Validate against exact
  supported distro/systemd releases; parent-reported 259.9 is not a substitute
  for live install test.

## Explicit outstanding decisions / independent review gates

1. **Proxy node semantic allowlist and parser sandbox** are blocking. Which
   proxy protocols and fields retain Web edit support, especially certificates,
   SSH keys, `dialer-proxy`, provider references and protocol nested options?
   Must preserve existing options or explicitly approve compatibility loss.
2. **Broker shared lock integration**: is CLI/installer quiescing acceptable, or
   can all root writer paths call one shared transaction library/lock? Installer
   may currently replace the config outside a future broker API.
3. **Post-save apply semantics**: keep disk saved on failed unprivileged reload,
   show pending and manual recovery (recommended), or add an separately reviewed
   reversible transactional runtime contract? No auto-root rollback.
4. **Service identity**: trusted NSS exact UID policy and account reuse guarantee;
   group-only is explicitly insufficient. socket ACLs/backlog/rate/concurrency.
5. **Backup retention/visibility** and whether root:service 0640 exposes config
   secrets to the already privileged web daemon (which already reads current
   config, but this is still an explicit data policy).
6. **Fallback group candidates**: direct + leaf + groups? Existing `isFallbackGroupAvailable`
   is `tunnel.IsClientRouteProxy` and includes concrete nodes, not selectors.
   Decide allowed set and validate candidate target exists in parsed static
   proxies/current proxy map without broadening root operation.
7. **Exact unit/mount and install/rollback policy** on supported host systemd;
   stop/write downtime; audit log retention.
8. Parent independent design review, security reviewer sign-off, negative test
   evidence, and threat boundary against malicious proxy definitions. Only after
   those gates may an implementation session be started. This document itself
   is not implementation approval and does not establish deployment readiness.

## Alternatives summary

| Design | Preserves Web CRUD | Root file integrity | Complexity / assessment |
|---|---:|---:|---|
| Broaden YAML to service group / drop sticky / best-effort chown | Yes | No, root inspector/replace race lost | Reject. |
| Run mihomo as root/add CAP_CHOWN | Yes | Root compromise blast radius; violates narrow runtime identity | Reject. |
| Generic root command/exec/CLI server | Yes | Unbounded root authority | Reject. |
| Immutable base + service overlay | Yes | Possible with careful immutable base | Major merge/revision/secret/rollback design; alternative if arbitrary protocols must remain. |
| Fixed typed AF_UNIX broker + SO_PEERCRED | Yes, subject to field allowlist | Potentially, after parser side-effect audit + shared lock | Preferred design candidate; not yet proven safe or approved. |
| Web read/preview; root-invoked CLI write | No (writes) | Yes | Safest host fallback; operator already asked to preserve CRUD, so not selected absent broker review. |

## References and evidence boundary

- Local source reviewed: `5gpn/nodes/{store,import,document,persist,lock*,file_safety*,cli}.go`,
  `5gpn/api/{nodes,fallback}.go`, `5gpn/configinspect/*`, shipped systemd
  `5gpn-mihomo.service` and `5gpn-intercept-cert.service`.
- Local environment has pinned `golang.org/x/sys/unix` `SO_PEERCRED`, `Ucred`
  and `GetsockoptUcred` API. These are primitives, not proof of broker safety.
- Local systemd 257 manuals document filesystem ListenStream ownership/mode and
  Accept=no semantics; parent reports another host at systemd 259.9. No unit was
  installed or run. No network search result was available/needed; no external
  library provenance is asserted.
- Permission observations are documented in
  `5gpn-host-authority-routing-decision-20261220.md` and the workspace evidence
  probes. Probe IDs substituted UID 65534, not a production account assertion.
- The public-only DNS change at current HEAD does not alter host file authority.
  Earlier deployment failures remain relevant and were not repaired by this ADR.
