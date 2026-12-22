#!/bin/sh
# Build an inert minimal root-image directory in the build workspace only.
# No service installation, account creation, mount or privilege changes.
# Pins MUST be reviewed independently; hashing untrusted input is not provenance.
set -eu
if [ "$#" -ne 5 ]; then
    echo 'usage: build-validator-image.sh REVIEWED_DIALECT NEW_OUTPUT_DIRECTORY PINNED_CATALOG_SHA256 PINNED_GENERATION REVIEWED_ASSET_DIRECTORY' >&2
    exit 2
fi
dialect=$1
output=$2
catalog=$3
generation=$4
assets=$5
case "$dialect" in ''|*[!a-zA-Z0-9._-]*) echo 'invalid dialect identifier' >&2; exit 2;; esac
case "$generation" in ''|*[!a-zA-Z0-9._-]*) echo 'invalid generation identifier' >&2; exit 2;; esac
case "$catalog" in ''|*[!a-f0-9]*) echo 'invalid catalog digest' >&2; exit 2;; esac
[ "${#catalog}" -eq 64 ] || { echo 'invalid catalog digest length' >&2; exit 2; }
if [ -e "$output" ] || [ -L "$output" ]; then echo 'output must not already exist' >&2; exit 2; fi
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
mkdir -m 0755 -- "$output"
output=$(CDPATH= cd -- "$output" && pwd)
mkdir -m 0755 -- "$output/bin" "$output/run" "$output/run/5gpn-config-validator" "$output/proc" "$output/dev" "$output/tmp"
# Copy only catalog-named bounded regular files, never recursively or via links.
# The worker independently repeats strict schema, metadata and semantic checks.
python3 - "$assets" "$output/assets" "$catalog" "$generation" "$dialect" <<'PY'
import hashlib, json, os, re, stat, sys
source, target, pin, generation, dialect = sys.argv[1:]
def unique(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate manifest field')
        d[k] = v
    return d
fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
def read(name, limit):
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= limit:
            raise ValueError('invalid asset metadata')
        with os.fdopen(f, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) != st.st_size:
            raise ValueError('asset changed or exceeds limit')
        return raw
    finally:
        os.close(f)
manifest = read('manifest.json', 1 << 20)
if hashlib.sha256(manifest).hexdigest() != pin:
    raise ValueError('independent catalog pin mismatch')
m = json.loads(manifest, object_pairs_hook=unique)
if set(m) != {'Version', 'Dialect', 'Generation', 'Entries'} or m['Version'] != '5gpn-pinned-assets-v1' or m['Dialect'] != dialect or m['Generation'] != generation:
    raise ValueError('catalog release binding mismatch')
if not isinstance(m['Entries'], list) or len(m['Entries']) > 128:
    raise ValueError('invalid entry count')
os.mkdir(target, 0o755)
def emit(name, raw):
    with open(os.path.join(target, name), 'xb') as f:
        f.write(raw)
    os.chmod(os.path.join(target, name), 0o444)
emit('manifest.json', manifest)
seen, total = set(), 0
for entry in m['Entries']:
    name = entry['ID']
    if not isinstance(name, str) or not re.fullmatch(r'[a-zA-Z0-9._-]{1,128}', name) or name in {'.', '..', 'manifest.json'} or name in seen:
        raise ValueError('invalid or duplicate asset identifier')
    seen.add(name)
    raw = read(name, 16 << 20)
    total += len(raw)
    if total > 32 << 20 or hashlib.sha256(raw).hexdigest() != entry['SHA256']:
        raise ValueError('asset size or digest mismatch')
    emit(name, raw)
os.close(fd)
os.chmod(target, 0o555)
PY
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.dialect=$dialect -X main.assetCatalogDigest=$catalog -X main.assetGeneration=$generation" -o "$output/bin/5gpn-config-validator" ./cmd/5gpn-config-validator)
printf '5gpn-validator-minimal-v1\n' > "$output/5gpn-validator-image-v1"
chmod 0555 "$output/bin/5gpn-config-validator"
chmod 0444 "$output/5gpn-validator-image-v1"
# No host certificates, arbitrary paths, providers or secrets are copied.
# Deploy only as a separately admitted immutable root-owned read-only image.
