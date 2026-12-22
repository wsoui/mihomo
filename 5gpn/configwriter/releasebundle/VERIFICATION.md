# Disposable packaging evidence (2026-12-22)

Scope: **local source-only inert packaging**, not authenticated release origin,
semantic validation, runtime approval or deployment readiness. Existing builders,
command sources and other lanes were not edited.

## Executed

- Standard-library unittest discovery: **16 tests passed**.
- `git diff --check -- 5gpn/configwriter/releasebundle`: no errors.
- Actual disposable build for **both linux/amd64 and linux/arm64**, then a separate
  CLI `verify` of the finished output: **22 inventoried files, 42 directories**.
  The manifest itself is the sole declared file-inventory exclusion.
- Build completion status 0, stderr empty, elapsed **18.97 seconds** for the final
  actual build. Outer diagnostic wrapper returned status 0 even on earlier
  diagnostic failures; the captured inner status, not the wrapper, establishes
  build success.
- Static inspection of all **six actual binaries** checked ELF64 little-endian,
  ET_EXEC, exact architecture, no PT_INTERP/PT_DYNAMIC, plus Go command package,
  linux target, architecture, CGO disabled, exe mode and trimpath metadata.
  **No produced binary was executed.**

Disposable artifacts (local evidence only; temporary paths may expire):

- `/tmp/5gpn-bundle-proof-16upwl9g/bundle`
- `/tmp/5gpn-bundle-proof-16upwl9g/build-result.json`

Synthetic test metadata, deliberately not real release trust:

- dialect: `synthetic-packaging-test`
- generation: `synthetic-disposable-g1`
- empty asset catalog SHA-256:
  `4431a04682cbdb21b73cc5dbda705daf72aafb5a4c6ec2d4ba93ce522cf5d742`
- declared Core SHA-256: 64 repeated `1` characters (placeholder; no Core supplied)
- finished manifest SHA-256:
  `359d87d4ee9bca2999f1fcca1bd3ecbd6bbfff5d6c55091a5c537e3524fd762d`

Actual binary SHA-256 inventory (these hashes are local byte identity only):

| Target | Artifact | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| amd64 | broker | 4788408 | `952626ed318b84d5d02262d2becc9cb85b61ea9f0e28c2cc0decdc7729452e8e` |
| amd64 | checker | 4182200 | `774d888d38fd0d206353607f28bf8b3c4d0800e40c4855c2b6302e880e4fa585` |
| amd64 | worker | 5382328 | `e0a6c0bae5a0308806189335816062cef49e506578bca9a9769e7994d25214dd` |
| arm64 | broker | 4587704 | `fea5187c20f60f823f4be812c804ed3734b51c83b641c2b1ae01212d26aa499a` |
| arm64 | checker | 4063416 | `d9c720cc9166139ae15fbf2c595643c03b2ff92f6584bd5c91e7d2dbb1ee48d6` |
| arm64 | worker | 5111992 | `4918ffcbafdfb3cf9692cfdf11aeb792812a7a0ee2647de51c8f91c631a6f36d` |

## Diagnostics and limitations discovered

The PATH `/usr/bin/go` launcher is Go 1.24.4, below this repository's Go 1.25
requirement. Automatic toolchain retrieval was not enabled. Final compilation
explicitly selected the already existing cached Go 1.25.0 toolchain at
`/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.25.0.linux-amd64` with PATH/GOROOT
and `GOTOOLCHAIN=local`. No toolchain/module installation or download occurred;
all writable build caches and temporary compiler files were confined to the
builder's own scratch, then cleaned.

Go 1.25 omits `-ldflags` from embedded build metadata when `-trimpath` is used.
An initially overstrict metadata assertion correctly prevented output, then was
adjusted to verify linker pins **when metadata is present** and document the
absence honestly. Tests retain a mismatched-present-pin refusal case. The
explicit independently supplied pins are still passed to the unchanged builders
and recorded in the closed manifest with resulting hashes; this is **not an
independent proof of compiled constant values**, source provenance or semantics.

No host config/production path, service, account, mount, ownership or existing
host permissions were changed. chmod operations applied only to newly created
workspace/temp artifacts and private scratch cleanup. There was no publish,
bootstrap or installation. Actual coordinated publisher/resource-refresh
orchestration and all semantic/systemd isolation/migration gates remain as listed
in README.md and the unchanged RELEASE-PUBLICATION contract.


## Post-independent-review rebuild (2026-12-22)

After fixing the sanitizer, bounds, exact mode and timeout findings, reran an
actual disposable `amd64`+`arm64` build and a separate CLI verify under a Go
1.25.0 absolute toolchain, with `GOTOOLCHAIN=local`, proxy/direct VCS disabled,
GOENV off, cache helper disabled and telemetry off. Build and verify both exited
0; 22 files and 42 directories were checked in each. No resulting binary was
executed. Evidence is in `/tmp/5gpn-bundle-reviewed-rebuild-20261222.log`; the
synthetic Core/catalog pins remain disposable and prove no release provenance.
The expanded standard-library suite passes 20 tests including hostile Go setting
exclusion, process-group timeout cleanup, pre-open unexpected-file refusal, and
asset IDs colliding with executable basenames.
