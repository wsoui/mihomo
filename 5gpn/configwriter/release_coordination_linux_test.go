//go:build linux

package configwriter

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func releaseFixture(t *testing.T, b *Backend, dir string) (*releaseControl, string, ReleaseState) {
	t.Helper()
	path := filepath.Join(dir, "release-control")
	if err := os.Mkdir(path, 0750); err != nil {
		t.Fatal(err)
	}
	state := ReleaseState{1, b.dialect, strings.Repeat("b", 64), b.assetCatalog, b.assetGeneration}
	raw, _ := json.Marshal(state)
	for name, data := range map[string][]byte{releaseLockName: {}, releaseStateName: raw} {
		if err := os.WriteFile(filepath.Join(path, name), data, 0640); err != nil {
			t.Fatal(err)
		}
	}
	c, err := newReleaseControlAt(path, state)
	if err != nil {
		t.Fatal(err)
	}
	b.release = c
	return c, path, state
}
func TestReleasePublisherBlockedThroughoutTransaction(t *testing.T) {
	for _, point := range []string{"validation", "before_rename", "renamed", "directory.fsynced", "published.readback"} {
		t.Run(point, func(t *testing.T) {
			b, dir := diskBackend(t)
			c, _, state := releaseFixture(t, b, dir)
			attempted := false
			attempt := func() {
				attempted = true
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
				defer cancel()
				p, err := c.publication(ctx)
				if p != nil {
					p.Close()
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("publisher entered during %s: %v", point, err)
				}
			}
			if point == "validation" {
				original := b.validator
				b.validator = workerFunc(func(ctx context.Context, binding Binding, old, next []byte) (Verdict, error) {
					attempt()
					return original.Validate(ctx, binding, old, next, nil)
				})
			} else {
				b.failpoint = func(at string) error {
					if at == point {
						attempt()
					}
					return nil
				}
			}
			result, err := diskMutate(b)
			if err != nil || result.Save != Saved || !attempted {
				t.Fatalf("transaction: %+v %v attempted=%v", result, err, attempted)
			}
			publisher, err := c.publication(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			state.AssetGeneration = "generation-2"
			if err = publisher.Publish(context.Background(), state); err != nil {
				publisher.Close()
				t.Fatal(err)
			}
			publisher.Close()
			if _, err = b.Read(context.Background()); !errors.Is(err, ErrReleaseUnavailable) {
				t.Fatalf("stale running broker read: %v", err)
			}
		})
	}
}
func TestReleaseStaleStartupAndInodeReplacement(t *testing.T) {
	for _, name := range []string{releaseStateName, releaseLockName, "directory"} {
		t.Run(name, func(t *testing.T) {
			b, dir := diskBackend(t)
			_, path, state := releaseFixture(t, b, dir)
			wrong := state
			wrong.AssetGeneration = "stale"
			if _, err := newReleaseControlAt(path, wrong); !errors.Is(err, ErrReleaseUnavailable) {
				t.Fatalf("stale startup: %v", err)
			}
			before, err := os.ReadFile(filepath.Join(dir, configName))
			if err != nil {
				t.Fatal(err)
			}
			b.failpoint = func(point string) error {
				if point != "before_rename" {
					return nil
				}
				if name == "directory" {
					if err := os.Rename(path, path+"-old"); err != nil {
						return err
					}
					if err := os.Mkdir(path, 0750); err != nil {
						return err
					}
					for _, file := range []string{releaseStateName, releaseLockName} {
						raw, err := os.ReadFile(filepath.Join(path+"-old", file))
						if err != nil {
							return err
						}
						if err = os.WriteFile(filepath.Join(path, file), raw, 0640); err != nil {
							return err
						}
					}
					return nil
				}
				raw, err := os.ReadFile(filepath.Join(path, name))
				if err != nil {
					return err
				}
				if err = os.WriteFile(filepath.Join(path, "replacement"), raw, 0640); err != nil {
					return err
				}
				return os.Rename(filepath.Join(path, "replacement"), filepath.Join(path, name))
			}
			result, err := diskMutate(b)
			if err == nil || result.Save != NotSaved {
				t.Fatalf("inode replacement: %+v %v", result, err)
			}
			after, err := os.ReadFile(filepath.Join(dir, configName))
			if err != nil || string(before) != string(after) {
				t.Fatal("denial changed config")
			}
		})
	}
}
func TestReleaseStateRequiresOneExactCanonicalJSONValue(t *testing.T) {
	b, dir := diskBackend(t)
	c, _, state := releaseFixture(t, b, dir)
	valid, _ := json.Marshal(state)
	for _, raw := range [][]byte{
		append(append([]byte(nil), valid...), byte('\n')),
		[]byte(`{"version":1,"version":1,"dialect":"` + state.Dialect + `","core_sha256":"` + state.CoreSHA256 + `","asset_catalog":"` + state.AssetCatalog + `","asset_generation":"` + state.AssetGeneration + `"}`),
		[]byte(strings.TrimSuffix(string(valid), `}`) + `,"unknown":true}`),
		append(append([]byte(nil), valid...), []byte(` {}`)...),
	} {
		path := filepath.Join(dir, "release-control", releaseStateName)
		if err := os.WriteFile(path, raw, 0640); err != nil {
			t.Fatal(err)
		}
		fd, err := os.Open(filepath.Join(dir, "release-control"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = c.readState(int(fd.Fd())); !errors.Is(err, ErrReleaseUnavailable) {
			fd.Close()
			t.Fatalf("accepted noncanonical state %q: %v", raw, err)
		}
		fd.Close()
	}
}

func TestReleaseLeaseCancellationAndMissingControl(t *testing.T) {
	b, dir := diskBackend(t)
	c, path, state := releaseFixture(t, b, dir)
	p, err := c.publication(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err = c.begin(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lease wait: %v", err)
	}
	if _, err = newReleaseControlAt(filepath.Join(path, "missing"), state); err == nil {
		t.Fatal("missing state accepted")
	}
}
