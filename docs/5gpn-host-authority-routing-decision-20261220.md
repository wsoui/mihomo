# Bounded follow-up: host authority and DNS route order

Historical evidence at `70d55f5a`: the parent subsequently relayed operator
approval of public-origin-only DNS overrides. The routing choice below is
superseded by `5gpn-dns-public-egress-contract.md` and its implementation.
The host write-authority incompatibility and measured evidence remain current.

This follow-up does **not** change routing behavior or loosen a protection. It
adds a seed-shaped counterexample test and records measured host-DAC results.
No live service, installed file, account, permission boundary, installer or
original worktree was changed. All permission experiments used throwaway /tmp
files and a child with UID/GID 65534, no supplementary groups, CapEff=0 and
NoNewPrivs=1. UID 65534 substitutes for an ordinary service identity; it is not
a claim that the production service uses that UID. The old unit's sole
CAP_NET_BIND_SERVICE does not authorize chown or sticky-directory replacement.

## 1. Why simply splitting the protected prefix is unsafe

The shipped seed is, in order:

1. Console-domain UDP and ports 80/8080/8443/5060 REJECT.
2. Non-INNER console-domain DIRECT; then console-domain REJECT for INNER.
3. Gateway /32 and private/loopback CIDR REJECT, all `no-resolve`.
4. The mandatory global UDP/443 REJECT; then MATCH.

The domain rules are **not** a complete management-address guard. The IP rules
also protect management addresses reached under a different hostname, raw IP,
or sniffed hostname. There is no separate published immutable management
address/port set that can replace that part of their job.

`TestBackendEvidenceDNSOrderingAndManagementBoundary` uses the exact seven
management-rule shapes and seven IP prefixes from that seed. It establishes:

- DNS concrete node and DIRECT work for public/unresolved-host metadata; a
  missing node rejects. Host-only tests do not exercise a gateway/private IP.
- Concrete gateway/private DstIP still rejects before either DNS target. Thus
  the user's requested ordering is **not implemented**, and this evidence test
  passing must not be reported as satisfying that requirement.
- The console allow/reject, UDP/443, SpecialRules, INNER, and extension direct/
  reject precedence remain unchanged.
- Counterexample to a blanket reorder: metadata with Host=127.0.0.1,
  SniffHost=dns-alias.example.com, DstIP=127.0.0.1, port=9090 has no management
  hostname match. A DNS DIRECT hint for the sniffed host would select DIRECT if
  the IP suffix were deferred; `RemoteAddress()` still names 127.0.0.1:9090.
  The current IP REJECT is what prevents that authorization. This is an
  in-memory routing proof, not a network attack or a claim about an existing
  reachable production endpoint.

The seed normally enables sniffer override-destination, which replaces Host
and clears DstIP on successful sniffing. That ordinary host-only path may make
DNS routing appear to work already. It does not prove safety for concrete-IP,
override-disabled, hosts-file or direct-IP metadata. Do not change IP handling
or silently reinterpret an explicit DIRECT request to conceal the distinction.

### Minimum routing decision / implementable options

- **Recommended conservative scope:** explicitly authorize DNS selection for
  public origins only. Management/gateway/private addresses stay non-overridable,
  including DIRECT, with destination resolution/alias/rebinding checks in the
  design. This narrows the literal requested order and needs confirmation; it
  must not be represented as full private/gateway overriding.
- **If private-origin DNS overrides are required:** define and publish a
  product-owned management-address/port deny boundary (including controller,
  console, loopback/link-local metadata and gateway anti-loop semantics), then
  allow only the separately authorized private destinations after it. Validate
  DNS DIRECT address resolution and node-vs-DIRECT behavior separately. This
  requires a reviewed product/config contract across tunnel and installer,
  not guessing that any IPCIDR REJECT can be moved. No such contract or runtime
  authority was invented in this task.

Do not make extension ClientRouteDirect inherit a DNS-only exception. Keep
extension capture and transformed/system INNER carriers on their existing full
prefix/address policies. Preserve the global UDP/443 guard independently of
SpecialRules, and keep epoch/config changes fail-closed.

## 2. Measured file ownership, not an assumed rename privilege

Probe artifacts outside the repository:
`../5gpn-review-evidence-20261220/backend-permission-probe.{py,jsonl}` and
`backend-offline-owner-probe.{py,jsonl}`. The latter uses the verified original
candidate binary and only its offline inspector/node CLI, never a listener.

| Directory and original file | Unprivileged child result |
| --- | --- |
| root:service 3770, root:service 0640 | Read allowed; writable open EACCES; temporary file is **service-owned** with inherited service GID; fchown to root EPERM; rename over root original EPERM; original bytes/owner unchanged. |
| root:service 2770, root:service 0640 | Chown still EPERM. Rename succeeds but replacement is **service-owned**, not root-owned, violating host inspector v2. Removing sticky does not preserve root ownership. This was tested only in a throwaway directory, not proposed as a fix. |
| root:service 3770, service:service 0640 | Write, preserve same owner and rename succeed; root-owner host inspector contract fails. |

The exact candidate offline commands independently confirm root-owned 0640
inspection/list success but service node-delete failure, with unchanged bytes.
The same service identity can list/delete a service-owned 0640 fixture, but
root host inspection rejects it. Inspector and node fixtures were separate:
the inspector fixture has synthetic TLS paths, while the node fixture is a
valid minimal node config, avoiding unrelated TLS-path validation failures.
An initial combined-fixture attempt failed candidate validation before file
persistence; it was corrected before drawing these write-authority conclusions.

Setgid propagates **group**, not UID. Atomic rename swaps the new inode and does
not inherit the old inode's owner. Directory write access, ReadWritePaths and
CAP_NET_BIND_SERVICE confer neither root chown nor sticky-file replacement.
Nodes persistence correctly fails at ownership preservation. Fallback's older
best-effort chown ignores errors but sticky rename still fails; in a nonsticky
directory it could publish a service-owned file and violate inspector contract.
Fallback additionally retains weaker revision locking, symlink/no-follow and
fsync semantics than nodes; that separate hardening item is not resolved here.

### No compatible host write design within the present constraints

Root-owned, non-group/other-writable host YAML; unprivileged in-process Web CRUD
that rewrites the same YAML; and no authorized privileged writer cannot all be
true simultaneously. Neither ACL write access (also weakens the security
meaning), service-wide root/CAP_CHOWN/CAP_FOWNER, removing sticky, nor ignoring
chown is an acceptable hidden workaround.

Available choices, **none deployed or newly authorized**:

1. **Recommended within the existing host trust boundary:** keep Web list/
   preview, make host writes explicitly unavailable/read-only, and use existing
   root-invoked offline node CLI for operator changes. This sacrifices Web CRUD;
   do not implement that product change without approval. Check any subsequent
   daemon write against root-created lock/backup ownership too.
2. Preserve Web CRUD via the upstream fixed container runtime (UID 10001 and
   `FIVEGPN_RUNTIME=container`, with container-specific inspector mode). This is
   an existing separate authority model, **not** a host flag bypass; requires
   a separately authorized deployment design and full runtime acceptance.
3. If host Web CRUD is mandatory, a reviewed narrow privileged writer or a
   root-owned immutable base plus service-owned validated overlay is a product
   architecture project. Both were explicitly outside this task; neither was
   built. An overlay also changes revision/import/fallback/inspector contracts.

## Unchanged gates

Original merged candidate remains a useful source/build integration result,
not a deployment-ready binary. Parent-reported systemd 255 / nondelegated cgroup
contract, schema 6 to 7 and old env/UI reconstruction, and the earlier full-suite
failures/timeouts remain open. No distro upgrade, reboot, production start,
installer rewrite, isolation bypass, migration, push, or external write occurred.
