# Pinned provider membership increment — 2026-12-22

## Implemented boundary

This is one finite extension of the existing necessary-check prototype, **not semantic approval**. No existing package/library replacement is needed: it reuses the already-admitted bounded YAML walk, immutable asset proof, existing weak group decoder, and names-only membership planner. No runtime provider/adapter/config constructor is imported or executed.

- `AssetSnapshot.providerOrder` retains private provider → ordered leaf-name slices while `LoadPinnedAssetSnapshot` already walks each admitted `proxy-provider-yaml` sequence. `VerifiedAssets` shares that immutable private metadata only after the existing exact declaration, unchanged baseline/candidate, catalog/dialect/policy and generation checks pass. The `leaves` ownership map remains separate and is never used to infer order. No runtime type classification was added.
- For `select`, `url-test`, `fallback`, and `load-balance`, the regex/type-filter-free plan now emits explicit compatible proxy members (preserving duplicates), then sorted configured static expansion when requested, then effective provider snapshots in `use` order (also preserving duplicate uses and duplicate emitted names).
- `include-all-providers` and `include-all` **replace** explicit `use` with sorted declared provider names. They do not enumerate the evidence map or include synthetic compatible group providers. Empty replacement remains replacement.
- Missing ordered evidence leaves membership unsupported (`supported=false`, no partial output), even when leaf ownership is known. Declaration/reference errors remain errors; absence of evidence never becomes an invented order or a membership certificate.
- Empty include-all-proxies inserts its static/builtin fallback only when effective use is also empty. Provider-only groups get no prepended fallback. Compatible group/provider collision checks apply only when compatible members would create a synthetic provider. Existing static/builtin-only fallback restrictions remain.
- One `MaxTreeNodes` membership work counter spans raw group/static subtrees, raw reference entries, declared-provider subtrees/keys, asset leaf insertion, and all group planning/fanout. The entire raw group subtree is preflighted before map/option decoding (also before `checkGroupOptions` on the reference path); provider declaration/key preflight precedes catalog allocation. Traversal recursion is depth-bounded and uses no caller-sized traversal stack. Context is checked during traversal, provider insertion, named collection, preflight and each provider emission. Sorted provider replacement and duplicate leaf emissions are charged before their allocation/append. Errors return no partial plan/catalog.
- `references.go` establishes that shared preflight budget, collects declared providers with cancellation, and passes already-bound assets and remaining work into the membership gate. Existing explicit reference, group/dialer cycle, fallback, candidate-binding and transaction/generation fences are retained. The earlier YAML syntax parser retains its independent global byte/tree bounds; these changes do **not** establish a bound on all yaml.v3 parser/decoder internal allocations.

## Exact source fence and fixtures

`testdata/group_membership_source.json` retains its existing declaration inventory and additionally pins full normalized declarations for:

- `adapter/provider/parser.go`: `ParseProxyProvider`, complete `proxyProviderSchema` and `healthCheckSchema` type declarations including all fields/tags;
- `adapter/provider/provider.go`: `NewProxiesParser`, `NewProxySetProvider`, `*baseProvider.setProxies`, complete `ProxySchema` type (alongside existing compatible constructor and getter);
- `adapter/provider/override.go`: `*overrideSchema.Apply`, complete `overrideSchema` type;
- `component/resource/fetcher.go`: `NewFetcher`, `*Fetcher[V].loadBuf`.

The test enforces exact inventories of **12 files / 24 declarations** and source equality, reading source without importing/executing it. A membership-specific AST normalizer pins functions plus complete type declarations. New negative drift controls cover YAML iteration order, provider append order, setter ordering, fetcher transfer, declared provider sorting, provider `filter` → `proxy` tag mutation, payload `proxies` tag mutation and override-tag mutation, alongside existing parser/groupbase controls.

`provider_membership_test.go` adds admitted two-provider fixtures with YAML leaf order `[z,a]`, reversed provider declaration/manifest order, explicit use duplicates, compatible-before-provider order, sorted/replacing include-all variants, all four group types, caller/AST/snapshot nonmutation, output nonaliasing, missing/partial/ownership-only evidence, undeclared use, static/builtin fallback restrictions, compatible collision behavior, stale generation and cross-transaction rejection, preflight/emission cancellation, duplicate leaf work exhaustion, and aggregate multi-group provider fanout exhaustion. Existing asset tests continue to cover unchanged/exact declarations, transformations, unsupported vehicles, leaf ambiguity and pinned bootstrap integrity. Both validator entry points are checked for their final `no approval issued` decline after the valid ordered-membership necessary checks.

## Verification

Affected commands (Go 1.25.0 linux/amd64):

- `go test -count=1 ./5gpn/configvalidator/... ./5gpn/configwriter/... ./cmd/5gpn-config-validator` — passed.
- `go test -race -count=1 ./5gpn/configvalidator/... ./5gpn/configwriter/... ./cmd/5gpn-config-validator` — passed.
- `go vet ./5gpn/configvalidator/... ./5gpn/configwriter/... ./cmd/5gpn-config-validator` — passed.
- `go list -deps ./5gpn/configvalidator` — 212 dependencies; no runtime adapter, config, hub, tunnel or resource/fetcher dependency.
- Existing tracked-worktree `git diff --check` — passed; explicit formatting/whitespace checks also cover the untracked increment files.

Logs are under `/tmp/provider-membership-{normal,race,vet}.log`, with dependency listing `/tmp/provider-membership-deps.txt`. Final validator-only normal/race/vet reruns after fixture refinements are in `/tmp/provider-membership-final-{normal,race,vet}.log`. No whole-repository test claim is made by this increment.

## Independent P2 review closure

1. **Decode/collection before budget:** raw group/reference preflight now runs ahead of all group option decoding, and raw provider declaration/key preflight runs before provider catalog allocation. The reference entrypoint shares one counter through collection and group planning. Wrapper tests use a globally valid ~52k-reference AST whose combined raw/reference charge exhausts before an intentionally invalid first option could decode, plus deterministic cancellation before the next decode. Provider tests cover key-charge exhaustion, cancellation before preflight and at the second catalog insertion, no partial result, and shared-counter exhaustion. No parser-internal allocation bound is claimed.
2. **Function-only source snapshots:** full `proxyProviderSchema`, `healthCheckSchema`, `ProxySchema`, and `overrideSchema` type declarations/tags are now exact inventory entries. A concrete `provider:"filter,omitempty"` → `provider:"proxy,omitempty"` mutation fails source parity without touching a function body.

The parent-owned `provider_membership_sealed_linux_test.go` and concurrent FD-admission implementation/tests were not edited. Post-P2 commands close tool-inherited fd 3/4 (`3>&- 4>&-`) rather than weakening any descriptor gate. Post-P2 normal and race runs of the affected validator/writer/worker package set, plus vet, all passed. The CGO-disabled `TestSealedProviderMembership` and full `CGO_ENABLED=0 go test -count=1 ./5gpn/configvalidator/...` run also passed (static suite log: `/tmp/provider-membership-p2-static.log`). Results/logs are collected in `/tmp/provider-membership-p2-{normal,race,vet,sealed}.log`; the sealed test is a supplemental-filter execution check, not full sandbox/image/FD admission. Source inventory, formatting/scoped whitespace, tracked diff checks and the unchanged 212-package inert dependency boundary also passed after these fixes.

## Deliberate limits

Regex inclusion/exclusion evaluation and `exclude-type` filtering remain unsupported by membership planning. No runtime adapter types are inferred from YAML. Provider constructor equivalence, malformed legacy protocol semantics, runtime refresh/version synchronization and filtering are not certified. Only unchanged supported pinned snapshot declarations supply ordered names; no additional file/network opens, health checks, subscriptions, constructors or live providers were added. Existing syscall worker isolation is unchanged; parser-internal allocations remain an independent existing limitation.

`Validate` and `ValidateWithAssets` still cannot approve. The future trusted broker must maintain the catalog generation fence through publication; this increment does not implement that handoff or enable production writes. No commit, push, reset, rebase, installation, service/config/permission or production change was performed. The pre-existing dirty worktree was preserved.
