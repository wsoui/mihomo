//go:build linux

package configvalidator

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"golang.org/x/sys/unix"
)

const FixedAssetDirectory = "/assets"
const FixedAssetManifest = "manifest.json"

type FixedAssetBootstrap struct {
	Snapshot   *AssetSnapshot
	Digest     string
	Generation string
}

// LoadFixedImageAssets verifies the actual worker sandbox before opening any
// asset. Compile-time pins must come from trusted release metadata. No request
// or configuration value can select the directory, manifest, names or pins.
func LoadFixedImageAssets(ctx context.Context, pinnedDigest, generation string) (FixedAssetBootstrap, error) {
	if err := VerifySandbox(); err != nil {
		return FixedAssetBootstrap{}, err
	}
	if !validDigest(pinnedDigest) || !nameOK(generation) {
		return FixedAssetBootstrap{}, errors.New("trusted asset release pin unavailable")
	}
	snap, err := loadFixedAssetsFromDir(ctx, FixedAssetDirectory, pinnedDigest, generation, true)
	if err != nil {
		return FixedAssetBootstrap{}, err
	}
	return FixedAssetBootstrap{Snapshot: snap, Digest: pinnedDigest, Generation: generation}, nil
}

// loadFixedAssetsFromDir is kept separate to test descriptor/path/metadata and
// digest behavior against synthetic temporary fixtures. Production callers use
// only LoadFixedImageAssets, which checks VerifySandbox first.
func loadFixedAssetsFromDir(ctx context.Context, dir, pinnedDigest, generation string, requireReadOnlyMount bool) (*AssetSnapshot, error) {
	if !validDigest(pinnedDigest) || !nameOK(generation) {
		return nil, errors.New("trusted asset release pin unavailable")
	}
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("fixed asset directory unavailable")
	}
	defer unix.Close(dirfd)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(dirfd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0222 != 0 || (requireReadOnlyMount && (unix.Fstatfs(dirfd, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0)) {
		return nil, errors.New("fixed asset directory is not immutable root-owned read-only data")
	}
	read := func(name string, limit int) ([]byte, error) {
		if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
			return nil, errors.New("invalid fixed asset identifier")
		}
		fd, e := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if e != nil {
			return nil, errors.New("fixed image asset unavailable")
		}
		f := os.NewFile(uintptr(fd), "fixed-image-asset")
		defer f.Close()
		var info unix.Stat_t
		if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != 0 || info.Nlink != 1 || info.Mode&0222 != 0 || info.Size < 1 || info.Size > int64(limit) {
			return nil, errors.New("fixed image asset metadata rejected")
		}
		b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
		if e != nil || len(b) > limit || int64(len(b)) != info.Size {
			return nil, errors.New("fixed image asset read failed")
		}
		return b, nil
	}
	manifest, err := read(FixedAssetManifest, MaxNodeBytes)
	if err != nil {
		return nil, err
	}
	var header AssetManifest
	if digest(manifest) != pinnedDigest {
		return nil, errors.New("fixed image catalog digest mismatch")
	}
	if err = strictAssetManifestDecode(manifest, &header); err != nil || header.Generation != generation || len(header.Entries) > MaxAssetEntries {
		return nil, errors.New("fixed image catalog generation mismatch")
	}
	blobs := make(map[string][]byte, len(header.Entries))
	total := 0
	for _, entry := range header.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.ID == FixedAssetManifest {
			return nil, errors.New("reserved asset identifier")
		}
		blob, e := read(entry.ID, MaxAssetBytes)
		if e != nil {
			return nil, e
		}
		total += len(blob)
		if total > MaxAssetTotalBytes {
			return nil, errors.New("fixed image asset total exceeds limit")
		}
		blobs[entry.ID] = blob
	}
	return LoadPinnedAssetSnapshot(ctx, manifest, blobs, pinnedDigest)
}

func strictAssetManifestDecode(raw []byte, m *AssetManifest) error {
	if len(raw) == 0 || len(raw) > MaxNodeBytes {
		return errors.New("invalid fixed manifest")
	}
	return wire.Decode(raw, m)
}

// CatalogExpectationForRequest returns only trusted build-time pins. The broker
// must independently fence release generation through transaction publication.
func (b FixedAssetBootstrap) CatalogExpectationForRequest() CatalogExpectation {
	return CatalogExpectation{Digest: b.Digest, Generation: b.Generation}
}
