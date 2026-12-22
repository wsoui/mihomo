//go:build linux

package configvalidator

import (
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixedFixture(t *testing.T) (string, CatalogExpectation) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned immutable fixture requires root")
	}
	_, m, b, e := assetFixture(t)
	dir := t.TempDir()
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, FixedAssetManifest), raw, 0444); err != nil {
		t.Fatal(err)
	}
	for name, data := range b {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0444); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0755) })
	return dir, e
}
func TestFixedAssetPreload(t *testing.T) {
	dir, e := fixedFixture(t)
	s, err := loadFixedAssetsFromDir(context.Background(), dir, e.Digest, e.Generation, false)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, pin, generation string }{
		{"wrong-digest", strings.Repeat("0", 64), e.Generation},
		{"wrong-generation", e.Digest, "other"},
		{"missing-pin", "", e.Generation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadFixedAssetsFromDir(context.Background(), dir, tc.pin, tc.generation, false); err == nil {
				t.Fatal("untrusted preload accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := loadFixedAssetsFromDir(ctx, dir, e.Digest, e.Generation, false); err == nil {
		t.Fatal("cancelled preload accepted")
	}
}
func TestFixedAssetPreloadMetadata(t *testing.T) {
	for _, kind := range []string{"writable-dir", "writable-file", "symlink-dir", "symlink-file", "hardlink", "missing", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir, e := fixedFixture(t)
			file := filepath.Join(dir, "p-cache")
			os.Chmod(dir, 0755)
			switch kind {
			case "writable-dir":
			case "writable-file":
				os.Chmod(file, 0644)
			case "symlink-dir":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				dir = link
			case "symlink-file":
				if err := os.Rename(file, file+"-real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(file+"-real", file); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(file, file+"-link"); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Rename(file, file+"-moved"); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Rename(file, file+"-moved"); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(file, 0444); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "writable-dir" {
				os.Chmod(dir, 0555)
			}
			if _, err := loadFixedAssetsFromDir(context.Background(), dir, e.Digest, e.Generation, false); err == nil {
				t.Fatal("unsafe metadata accepted")
			}
		})
	}
}
