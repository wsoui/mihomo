# Unified inert release staging (SOURCE ONLY)

`build_release_bundle.py` closes the **local packaging** gap only. It reuses
`../systemd/build-broker.sh` and `../systemd/build-validator-image.sh` unchanged,
builds the existing checker, and emits one closed-layout staging directory for
reviewed `linux/amd64`, `linux/arm64`, or both. It does not implement a launcher,
installer, publisher, bootstrap, runtime parser, semantic validator, or service.
The existing ADR and `../systemd/RELEASE-PUBLICATION.md` remain controlling.
Existing systemd templates, Python/Go standard tooling and existing build scripts
are reused; no dependencies, services or accounts need installation.

## Invocation

Have Python 3, Linux `renameat2`, `/proc/self/fd`, a Go toolchain satisfying
`go.mod`, and the project's dependencies **already available locally**. Set PATH
(and GOROOT when necessary) to that existing toolchain. Build and metadata inspection use one sanitized environment and an explicit
absolute Go 1.25+ executable: `GOTOOLCHAIN=local`, `GOPROXY=off`,
`GONOPROXY=none`, empty `GOPRIVATE`, `GOVCS=*:off`, `GOSUMDB=off`, `GOENV=off`,
`GOWORK=off`, empty GOFLAGS, `GOOS=linux`, `CGO_ENABLED=0`, no GOCACHEPROG,
telemetry disabled, existing module-cache path and private scratch GOCACHE/
GOTMPDIR. No Go module or toolchain download route is configured. Module cache is
an existing local input; its immutability depends on the trusted local host and
cache owner. Missing dependencies/toolchains fail closed.
No produced binary is executed, even during verification.

Supply the dialect, Core digest, catalog digest and generation from **independently
reviewed release metadata**, not values blindly derived from an untrusted input.
The scripts cannot authenticate that origin. The Core digest is a declared
external pin: the actual runtime Core binary is **not** bundled or authenticated.

```sh
python3 5gpn/configwriter/releasebundle/build_release_bundle.py build \
  --dialect "$REVIEWED_DIALECT" --core-sha256 "$REVIEWED_CORE_SHA256" \
  --catalog-sha256 "$REVIEWED_CATALOG_SHA256" --generation "$REVIEWED_GENERATION" \
  --arch amd64 --arch arm64 \
  --assets "$REVIEWED_ASSET_DIRECTORY" --output "$FRESH_STAGING_DIRECTORY"
```

Use one `--arch` to retain only that reviewed target. The unchanged broker
builder always compiles **both** targets into private scratch; the unselected
broker is discarded, never included in the finished bundle. Worker and checker
are compiled only for selected targets. No architecture inference from host or
execution of cross-built binaries occurs.

The output parent must already exist. Existing files/directories and dangling
symlinks at the output name are rejected. Source/output ancestor symlinks and
`..` components are refused. Use a trusted local workspace parent, not an
attacker-writable shared directory. A private sibling scratch holds all staged
files and writable Go caches. Completion verifies it and atomically renames it
with Linux `RENAME_NOREPLACE`; a raced destination is never overwritten. Failure
cleans only this invocation's scratch, leaving any existing/raced output alone.
This atomic directory visibility is **not** an fsync/power-loss durability proof,
production publication, or defense against arbitrary root mutating the workspace.
A command timeout is five minutes per subprocess; interrupted/killed builders
may leave their private scratch for separately reviewed cleanup.

## Exact layout

```text
manifest.json                    # closed release metadata; excludes only itself
NOTICE.txt                       # explicit source-only/non-approval notice
RELEASE-PUBLICATION.md            # unchanged coordinated publication contract
linux-<arch>/root/
  usr/libexec/5gpn-config-writer
  opt/5gpn/bin/5gpn-config-check
  usr/lib/systemd/system/
    5gpn-config-writer.service
    5gpn-config-writer.socket
    5gpn-config-validator.service
  usr/lib/sysusers.d/5gpn-config-writer.conf
  usr/lib/tmpfiles.d/5gpn-config-writer.conf
  usr/lib/5gpn-validator/root/
    5gpn-validator-image-v1
    bin/5gpn-config-validator
    assets/manifest.json
    assets/<exact catalog-named files only>
    run/5gpn-config-validator/     # empty inert mount target
    proc/ dev/ tmp/               # empty inert image directories
```

Each `linux-<arch>/root` is a **mapping tree**, not the host filesystem and not a
ready-to-run root image for the broker. The validator subtree alone is the
existing minimal worker root-directory image. Fixed mapping matches the units
and checker integration: `/usr/libexec`, `/opt/5gpn/bin`, and
`/usr/lib/5gpn-validator/root`. Unit/sysusers/tmpfiles contents are copied as
inert files; no substitutions or execution happen. No ownership, accounts,
ACLs, mounts or host permissions are changed. Newly created binary artifacts
are 0555, inert regular files 0444, directories 0755 except existing worker
assets convention 0555. These artifact modes are not production ownership or
permission admission. To remove its own scratch as an unprivileged builder,
cleanup restores directory write bits **only inside its private scratch**.

## Manifest and verification

The versioned closed manifest binds all four independent release pins, the
ordered selected architecture set, the exact mapping, and sorted inventories of
**every regular artifact file** (SHA-256, size, mode) and **every directory**
(mode, including empty image mount targets). Only `manifest.json` is explicitly
excluded from its own hash inventory, avoiding a self-hash fiction. This manifest
is not signed, authenticated provenance, a source commit certification or a
reproducibility promise. Local Go VCS metadata may report dirty source accurately;
no clean-source/build-origin claim is synthesized.

Catalog reads use descriptor-relative no-follow bounded regular single-link
reads, repeated file identity/metadata checks, strict UTF-8/duplicate-free closed
JSON schema, explicit generation/dialect/catalog pin equality, safe flat IDs,
per-file digests and size/count/aggregate bounds. Only named verified bytes are
snapshotted; extra input directory files are ignored, never recursively copied.
Asset content is not interpreted as YAML, provider, geodata or runtime config.
Worker semantic/schema/reference admission is still an independent runtime gate.

Verification repeats exact independent pin and layout checks, inventory/hashes,
mode checks and asset pins. Every broker, checker and worker is inspected as a
64-bit little-endian static ELF (`ET_EXEC`, exact amd64/arm64 `e_machine`, no
interpreter/dynamic program headers). `go version -m` reads build metadata without
executing the artifact: command package, GOOS/GOARCH, CGO=0 and trimpath/exe
settings must match. Broker/worker linker pin declarations are compared **when
Go includes `-ldflags` metadata**. Current Go 1.25 omits those declarations under
`-trimpath`; the builder still supplies the explicit pin linker arguments and
binds the resulting binary hashes in the manifest, but does **not** independently
prove the compiled constant values. No binary execution or invented provenance
is substituted for that limitation. These are consistency checks, not a proof
that build metadata or hostile executable code is honest.
Checker has no linker pins of its own; its inventory digest binds it to this
bundle and it continues to require the runtime request's independent Core pin.

```sh
python3 5gpn/configwriter/releasebundle/build_release_bundle.py verify \
  --dialect "$REVIEWED_DIALECT" --core-sha256 "$REVIEWED_CORE_SHA256" \
  --catalog-sha256 "$REVIEWED_CATALOG_SHA256" --generation "$REVIEWED_GENERATION" \
  --arch amd64 --arch arm64 --bundle "$STAGING_DIRECTORY"

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s 5gpn/configwriter/releasebundle -p 'test_*.py' -v
```

Tests use explicitly synthetic ELF/build-metadata fixtures (never provenance or
real compilation evidence) to cover closed inventories, both/selected layouts,
existing and dangling-symlink outputs, raced output no-replace, invalid/mismatched
pins/dialects/generations/architectures, traversal and symlink/hardlink sources,
closed/duplicate JSON, blob digests, build failures and scratch cleanup, artifact
corruption, extra/missing files/directories, compiled pin mismatch, architecture
mismatch and dynamic/truncated ELF refusal. A separate disposable real build can
exercise the available local toolchain with an **empty synthetic** pinned asset
catalog. Such evidence says nothing about real release origins or semantics.

## Remaining gates: intentionally not solved here

- Actual independently authenticated release selection, runtime Core origin,
  anti-rollback/global generation uniqueness and source/build review.
- Authorized, offline coordinated bootstrap/migration of fixed identities,
  persistent locks/control state, directories, ownership, units, sockets and
  preserved config; no `active.json` or `publication.lock` is supplied here.
- A real separately authorized **coordinated publisher and refresh orchestrator**
  for all runtime/worker/provider/geodata resources. It must quiesce
  nonparticipants, hold `AcquireReleasePublication` exclusively before touching
  resources, freeze/verify them, do required durability work, publish active
  state, handle uncertain post-rename failures offline, never reuse generations,
  and restart a freshly matching broker. Metadata alone is not resource
  publication, origin authentication or cache refresh coordination. Follow the
  packaged `RELEASE-PUBLICATION.md`; this builder never acquires its host lock.
- Full packaged root-consumer/installer/CLI safety review and shared lock/CAS
  coverage; actual unprivileged worker/systemd isolation and peercred proof;
  complete compatibility/semantic acceptance and save/live/rollback checks.
  Existing fail-closed worker limitations are not widened or bypassed.

**No semantic approval or deployment-ready claim is made by this source change,
test suite, static inspection, or successful disposable bundle build.**
