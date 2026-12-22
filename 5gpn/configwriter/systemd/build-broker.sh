#!/bin/sh
# Build into a fresh release staging directory; never install or start units.
set -eu
if [ "$#" -ne 6 ]; then echo 'usage: build-broker.sh DIALECT CORE_SHA256 ASSET_CATALOG_SHA256 ASSET_GENERATION OUTPUT_AMD64 OUTPUT_ARM64' >&2; exit 2; fi
dialect=$1; core_sha256=$2; asset_catalog=$3; asset_generation=$4; amd64=$5; arm64=$6
case "$dialect" in ''|*[!a-zA-Z0-9._-]*) echo 'invalid dialect' >&2; exit 2;; esac
case "$core_sha256" in *[!a-f0-9]*|'') echo 'invalid Core SHA-256' >&2; exit 2;; esac
[ "${#core_sha256}" -eq 64 ] || { echo 'invalid Core SHA-256' >&2; exit 2; }
case "$asset_catalog" in *[!a-f0-9]*|'') echo 'invalid asset catalog SHA-256' >&2; exit 2;; esac
[ "${#asset_catalog}" -eq 64 ] || { echo 'invalid asset catalog SHA-256' >&2; exit 2; }
case "$asset_generation" in ''|*[!a-zA-Z0-9._-]*) echo 'invalid asset generation' >&2; exit 2;; esac
[ "${#asset_generation}" -le 128 ] || { echo 'invalid asset generation' >&2; exit 2; }
for output in "$amd64" "$arm64"; do [ ! -e "$output" ] && [ ! -L "$output" ] || { echo 'output path exists' >&2; exit 2; }; done
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
ldflags="-s -w -X main.dialect=$dialect -X main.coreSHA256=$core_sha256 -X main.assetCatalogDigest=$asset_catalog -X main.assetGeneration=$asset_generation"
(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=true -ldflags "$ldflags" -o "$amd64" ./cmd/5gpn-config-writer)
(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=true -ldflags "$ldflags" -o "$arm64" ./cmd/5gpn-config-writer)
