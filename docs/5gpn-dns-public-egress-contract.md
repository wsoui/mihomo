# Fork DNS client egress: public origins only

The parent session reports the operator confirmed this safety scope on
2026-12-20. This supersedes the unresolved DNS-scope choice recorded in the
previous decision document; it does **not** resolve host YAML write authority.

## Deliberate contract, not arbitrary rule reordering

Management protection and the entire operator prefix through the canonical
UDP/443 guard remain first. DNS `egress_group` may select DIRECT or an available
real leaf proxy for an ordinary **public-origin** client connection; only then
is the ordinary remainder / MATCH skipped. No private REJECT rule is deleted,
moved, or generically skipped. Existing operator prefix routes/rejections also
retain precedence. The old literal “DNS egress before gateway/private REJECT”
request is intentionally narrowed: management, gateway and non-public addresses
are never overridden by a DNS egress hint. No-hint ordinary routing is unchanged.

At `70d55f5a` that stronger contract was NOT already established: unresolved
origins and missing IPv6/unspecified prefix coverage could receive DNS DIRECT or
a real proxy without public-scope validation or endpoint pinning. Merely leaving
the seven IPv4 CIDRs in place was insufficient. This patch adds the missing
runtime authorization rather than claiming the old tests proved it.

## Runtime checks

- Mandatory UDP/443 guard stays independent of DNS, SpecialRules and shortcut
  routing. INNER / transformed extension and managed system egress are not
  given this DNS-only path or any new authority.
- The safety prefix is checked for both RuleHost (SniffHost preferred) and the
  actual dial Host. A sniffed alias cannot hide a management Host, and a public
  dial Host cannot hide a management SniffHost. Prefix decisions retain their
  rule identity; the existing console DIRECT rule is a management route, not a
  DNS override. Console blocked ports and UDP remain REJECT.
- The original supplied DstIP is saved before the prefix helper can rewrite it
  using hosts. Every supplied DstIP must be public and not the managed gateway.
- Resolve the actual dial Host, NOT a different SniffHost; no actual destination
  fails closed. Literal targets are checked directly. Operator hosts aliases
  follow the existing resolver path. Every returned origin address must pass the
  product's existing `netguard.IsPubliclyRoutable` predicate and fake-IP check,
  and must differ from the managed gateway. Empty/error/mixed unsafe answers
  reject. Missing address policy or gateway source rejects.
- The audited scope excludes loopback, RFC1918, CGNAT, ULA, link-local, unspecified,
  multicast, documentation/benchmark/reserved, mapped/transition and zoned
  addresses. This is the same conservative IANA scope used for product egress,
  not just `IsGlobalUnicast` and not a BGP reachability assertion.
- Re-evaluate the prefix on the checked address, so no-resolve public IP REJECT
  rules that only become applicable after DNS still win. Epoch changes reject.
- Final use rechecks the live DNS hint/typed extension precedence, actual proxy
  map/type, gateway snapshot, public predicate and config epoch. Removed/retyped
  target or withdrawn authorization rejects; missing REJECT yields an error,
  never MATCH or implicit DIRECT.
- Pass a cloned Host-empty pinned IP to both TCP and UDP outbounds. Do not run
  the later hosts rewrite for this DNS path. A second origin DNS lookup or hosts
  change cannot replace the checked IP. Application bytes retain their original
  Host/SNI; the concrete proxy receives an IP destination, not remote DNS
  responsibility. Proxy server endpoint configuration remains operator-owned.

Resolver selection follows ordinary mihomo origin resolver/hosts configuration;
on this product the configured origin path must provide real upstream addresses,
not the client steering gateway. A mistakenly steered gateway answer rejects
rather than becoming a loop. No new external resolver/service dependency added.

## UI/API coordination

DNS explanation adds optional `egress_scope: "public-origin-only"` when an actual
DNS rule supplies an egress hint. This describes the downstream contract, NOT
proof that a future client connection is authorized. Capture/no-hint diagnostics
omit it. No state schema migration is needed.

Recommended label/help text for the existing egress picker:

> DNS 出口仅作用于公网目标；不能覆盖管理面、网关、私网或特殊用途地址保护。
> DIRECT 仍经网关校验并连接真实公网源站。目标不存在、解析失败或包含非公网地址时拒绝连接，不回退 MATCH。

Do not present a saved rule or DNS explanation as successful runtime connection
acceptance. DIRECT means no leaf proxy for the checked origin, not a blanket
permission to reach local services. No frontend files were edited in this lane.

## Verification / remaining deployment blockers

Targeted tests cover DIRECT + real proxy, missing/retyped targets, both management
identities, global UDP443, SpecialRules, INNER/extensions, all listed non-public
classes, resolver error/empty/mixed answers, hosts alias/rebinding, pinned TCP/UDP
handoff, post-resolution operator rejection and epoch/source/claim withdrawal.
The product predicate is separately tested with its IANA address matrix; tunnel
unit tests inject a strict public fixture allowlist to avoid an import cycle.

Host root-owned YAML + non-root Web CRUD remains unresolved and was not changed
to read-only, service-owned, privileged or container mode. Fallback legacy
persistence hardening was intentionally not combined with this destination-
authority patch; its locking/no-follow/fsync gap remains open. This candidate is
NOT deployable while that product decision, runtime acceptance, state conversion
and the earlier broad-suite failure/timeout gates remain open. Parent owns OS
backup/upgrade work; this lane did not touch production or push.
