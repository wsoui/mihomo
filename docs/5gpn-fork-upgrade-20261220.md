# Local fork integration candidate — 2026-12-20

This branch merges stable `v1.19.30-monolith.37` (commit
`3b089142684a6b33215537431dd652564f28f6fb`, annotated tag object
`37e4b012e123b01350ceeb55aa7deae8fb43db9e`) into saved local
`20a3e263b8b2bd8df2c660277a46d5073092c004`. Common base:
`bcbd3066a7ce16ef3fe9e98bf8081123588ad3af`.

## Explicit downstream extensions

The authenticated `/5gpn/nodes` CRUD/edit and `/5gpn/fallback` endpoints,
`5gpn-nodes:1` / `5gpn-fallback:1` capabilities, DNS `egress_group` field and
client-routing hook, and outbound SS/SS2022 `proxy-protocol` opt-in are local
fork functionality, not claims of upstream support. Imported nodes default
`proxy-protocol` to false. Existing local revision and backup semantics remain.

Three text conflicts were reconciled function by function: capabilities plus
upstream location service and successful-start readiness; separate concrete-node
DNS routing catalog plus upstream narrow extension egress predicate; union of
local and upstream tunnel tests. No wholesale ours/theirs replacement was used.

Automatic merge also needed a semantic fix: DNS policy lives in the upstream
immutable runtime snapshot, not the removed `Resolver.policy` field. DNS egress
claims now fail closed if the canonical routing boundary disappears. DNS DIRECT
selection is permitted through the verified DIRECT adapter without broadening
fallback's concrete-node-only catalog or extension egress authority.

All locally added tests and upstream tests in locally touched test files are
retained. Older upstream dial tests were refactored with their new APIs;
transformed UDP was intentionally retired upstream and is not resurrected.
The old silent DNS document reorder test is replaced upstream by strict
current-schema rejection. No migrations or weakened isolation are added here.

## NOT deployment-ready: unresolved contracts

1. **Host config write authority.** Upstream host inspector v2 requires root-owned
   YAML, not group-writable (`5gpn/configinspect/platform_unix.go`). The service
   user cannot replace/preserve ownership of root-owned 0640 YAML in a sticky
   directory. Local API code is preserved, but passing root-run temp-file tests
   does not prove the non-root service can write. Fallback persistence also has
   older, weaker locking/no-follow/fsync semantics than the nodes store. No
   root helper, privilege bridge, broad chown, or inspector relaxation was added.
2. **DNS public-origin-only contract (scope decision received).** Parent reports
   operator approval of public-only DNS egress: management/gateway/private and
   all special-purpose addresses are not overridable. The original literal
   DNS-before-private ordering is deliberately superseded. The entire upstream
   fixed prefix remains first; DNS leaf/DIRECT selection additionally validates
   and pins public origins. See `5gpn-dns-public-egress-contract.md` for runtime
   checks, UI coordination and exact acceptance scope. This resolves the local
   scope/implementation item, not the other deployment gates.
3. **Production runtime gate.** Parent's read-only evidence reports systemd 255,
   `Delegate=no`, `ProtectControlGroups=yes`. Stable requires systemd >=257,
   pure cgroup v2 memory/pids delegation and mandatory worker startup isolation.
   No startup/probe bypass was attempted, and no live daemon was started.
4. **Persistent-state / installer gate.** Existing intercept schema 6 must not be
   relabeled to schema 7; there is no official converter. Old 38-key dns.env and
   flat UI layout are not current-schema installation state. New-host or OS
   upgrade and deliberate state reconstruction remain outside this lane.
5. **Platform scope.** Linux amd64 is the candidate target. The old fallback
   `syscall.Stat_t` uses were moved behind Unix/Windows files so this local API
   does not inherently break the upstream Windows build; this is not a Windows
   deployment certification.

## Bounded follow-up evidence

The follow-up did not implement an unsafe DNS-before-private reorder or add
privileged write machinery. See
[`5gpn-host-authority-routing-decision-20261220.md`](5gpn-host-authority-routing-decision-20261220.md)
for the tested management-alias counterexample, full seed-shaped routing matrix,
measured unprivileged 3770/2770 + root/service 0640 rename/chown outcomes, exact
candidate offline inspector/node-write checks and minimum product decisions.
That document records the historical state at the evidence-only follow-up.
The later parent-relayed public-only decision and implementation are documented
in `5gpn-dns-public-egress-contract.md`; host write authority remains unresolved.

## Verification / build

`go.mod` floor remains 1.25.0. `/usr/bin/go` is actually Go 1.24.4 with auto
selection; use explicit cached toolchains rather than `GOTOOLCHAIN=local` on
that launcher. Candidate release-line build uses cached Go 1.26.12,
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTOOLCHAIN=local`,
`-tags with_gvisor -trimpath` and upstream static/version/build-time ldflags.
The candidate version includes `-wsoui-candidate` to avoid impersonating an
unmodified upstream stable release. Build uses repository CA bundle unchanged;
release CI normally refreshes that bundle from the builder's trust store.

Detailed logs and complete 23-path patch coverage are recorded outside source
in `../5gpn-review-evidence-20261220/backend-*.log` and
`backend-patch-coverage.md`. Only local worktree/git objects and evidence were
written. No push, deployment, production edits, or external writes occurred.
