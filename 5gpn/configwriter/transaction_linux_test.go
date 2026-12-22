//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Real filesystem tests deliberately run underneath the root-owned checkout,
// not /tmp (a writable ancestor must be rejected by the production walker).
// Test validators exercise sequencing ONLY and are not isolation evidence.
func diskBackend(t *testing.T) (*Backend, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root ownership in disposable checkout; no production paths")
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(cwd, ".writer-fs-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err = os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, configName), []byte(fixture), 0640); err != nil {
		t.Fatal(err)
	}
	worker := workerFunc(func(_ context.Context, b Binding, old, next []byte) (Verdict, error) {
		if digest(old) != b.Baseline || digest(next) != b.Candidate {
			return Verdict{}, ErrInvalidVerdict
		}
		return Verdict{b, true}, nil
	})
	b, err := newBackendAt(dir, 0, worker, "test-sequencing-only")
	if err != nil {
		t.Fatal(err)
	}
	b.assetCatalog, b.assetGeneration = strings.Repeat("a", 64), "test-generation"
	return b, dir
}
func diskMutate(b *Backend) (Result, error) {
	r, _ := Revisions([]byte(fixture))
	return b.Mutate(context.Background(), r, Update{Name: "alpha", Node: []byte(replacement)})
}

func TestFilesystemDurableCommitAndBackup(t *testing.T) {
	b, dir := diskBackend(t)
	result, err := diskMutate(b)
	if err != nil {
		t.Fatal(err)
	}
	if result.Save != Saved || result.Runtime != RuntimeNotAttempted || result.SavedRevision == "" {
		t.Fatalf("%+v", result)
	}
	saved, err := b.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if digest(saved) != result.SavedRevision {
		t.Fatal("readback hash differs")
	}
	if err = VerifyDelta([]byte(fixture), saved, Update{Name: "alpha", Node: []byte(replacement)}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	backups := 0
	for _, entry := range entries {
		name := entry.Name()
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(dir, name), &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Mode&07777 != 0640 {
			t.Fatalf("bad metadata %s: %+v", name, st)
		}
		if strings.HasPrefix(name, candidatePrefix) {
			t.Fatal("orphan candidate")
		}
		if strings.HasPrefix(name, backupPrefix) {
			backups++
			raw, _ := os.ReadFile(filepath.Join(dir, name))
			if !bytes.Equal(raw, []byte(fixture)) {
				t.Fatal("bad backup")
			}
		}
	}
	if backups != 1 {
		t.Fatalf("backups=%d", backups)
	}
	stale, err := diskMutate(b)
	if !errors.Is(err, ErrConflict) || stale.Save != NotSaved {
		t.Fatalf("stale result %+v %v", stale, err)
	}
}

func TestFilesystemFailpointsPreAndPostPublication(t *testing.T) {
	points := []string{"locked", "read", "validated", "backup.created", "backup.written", "backup.metadata", "backup.fsynced", "backup.readback", "backup.durable", "candidate.created", "candidate.written", "candidate.metadata", "candidate.fsynced", "candidate.readback", "before_recheck", "before_rename", "renamed", "directory.fsynced", "published.readback"}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			b, dir := diskBackend(t)
			hit := false
			b.failpoint = func(p string) error {
				if p == point {
					hit = true
					return errors.New("injected IO boundary")
				}
				return nil
			}
			result, err := diskMutate(b)
			if err == nil || !hit {
				t.Fatalf("point not exercised: %+v %v", result, err)
			}
			raw, e := os.ReadFile(filepath.Join(dir, configName))
			if e != nil {
				t.Fatal(e)
			}
			post := point == "renamed" || point == "directory.fsynced" || point == "published.readback"
			if post {
				if result.Save != CommitUnknown || !errors.Is(err, ErrCommitUnknown) || result.BaselineRevision == "" || result.CandidateRevision == "" || result.SavedRevision != "" {
					t.Fatalf("false certainty: %+v %v", result, err)
				}
				if digest(raw) != result.CandidateRevision {
					t.Fatal("post-rename file was rolled back")
				}
			} else if result.Save != NotSaved || !bytes.Equal(raw, []byte(fixture)) {
				t.Fatalf("pre-publication changed original: %+v", result)
			}
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), candidatePrefix) {
					t.Fatal("candidate leaked")
				}
			}
		})
	}
}

func TestFilesystemConcurrentIndependentBackendsOneCASWinner(t *testing.T) {
	b, dir := diskBackend(t)
	const count = 12
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other, e := newBackendAt(dir, 0, b.validator, b.dialect)
			if e != nil {
				t.Error(e)
				return
			}
			other.assetCatalog, other.assetGeneration = b.assetCatalog, b.assetGeneration
			r, e := diskMutate(other)
			if e == nil && r.Save == Saved {
				wins.Add(1)
			} else if errors.Is(e, ErrConflict) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected %+v %v", r, e)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != count-1 {
		t.Fatalf("wins %d conflicts %d", wins.Load(), conflicts.Load())
	}
}

func TestFilesystemRejectsUnsafeObjects(t *testing.T) {
	for _, kind := range []string{"target-symlink", "target-hardlink", "target-fifo", "target-mode", "target-owner", "lock-symlink", "lock-hardlink", "lock-owner", "lock-fifo", "ancestor-symlink", "directory-writable", "access-acl"} {
		t.Run(kind, func(t *testing.T) {
			b, dir := diskBackend(t)
			target := filepath.Join(dir, configName)
			lock := filepath.Join(dir, lockName)
			switch kind {
			case "target-symlink":
				os.Rename(target, target+".real")
				os.Symlink(configName+".real", target)
			case "target-hardlink":
				os.Link(target, target+".link")
			case "target-fifo":
				os.Remove(target)
				if e := unix.Mkfifo(target, 0640); e != nil {
					t.Fatal(e)
				}
			case "target-mode":
				os.Chmod(target, 0660)
			case "target-owner":
				os.Chown(target, 65534, 0)
			case "lock-symlink":
				os.Symlink(configName, lock)
			case "lock-hardlink":
				os.Link(target, lock)
			case "lock-owner":
				os.WriteFile(lock, nil, 0640)
				os.Chown(lock, 65534, 0)
			case "lock-fifo":
				if e := unix.Mkfifo(lock, 0640); e != nil {
					t.Fatal(e)
				}
			case "ancestor-symlink":
				link := dir + "-link"
				if e := os.Symlink(dir, link); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { os.Remove(link) })
				b.directory = link
			case "directory-writable":
				os.Chmod(dir, 0770)
			case "access-acl":
				// Linux ACL xattr: version2 + user_obj rw + named uid65534 r + group_obj r + mask r + other none.
				acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 254, 255, 0, 0, 4, 0, 4, 0, 255, 255, 255, 255, 16, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255, 255}
				if e := unix.Setxattr(target, "system.posix_acl_access", acl, 0); e != nil {
					t.Skipf("ACL unsupported: %v", e)
				}
			}
			r, e := diskMutate(b)
			if e == nil || r.Save != NotSaved {
				t.Fatalf("unsafe %s accepted %+v %v", kind, r, e)
			}
		})
	}
}

func TestFilesystemLockCancellationAndValidationUnderLock(t *testing.T) {
	b, dir := diskBackend(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	b.validator = workerFunc(func(ctx context.Context, binding Binding, _, _ []byte) (Verdict, error) {
		close(entered)
		select {
		case <-release:
			return Verdict{binding, true}, nil
		case <-ctx.Done():
			return Verdict{}, ctx.Err()
		}
	})
	done := make(chan error, 1)
	go func() { _, e := diskMutate(b); done <- e }()
	<-entered
	other, e := newBackendAt(dir, 0, b.validator, b.dialect)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, e = other.Read(ctx)
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("lock not held through validation: %v", e)
	}
	close(release)
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

func TestFilesystemDetectsChangesBeforePublication(t *testing.T) {
	for _, kind := range []string{"target", "lock", "ancestor", "candidate"} {
		t.Run(kind, func(t *testing.T) {
			b, dir := diskBackend(t)
			changed := []byte(fixture + "operator-change: true\n")
			b.failpoint = func(point string) error {
				if point != "before_recheck" {
					return nil
				}
				switch kind {
				case "target":
					return os.WriteFile(filepath.Join(dir, configName), changed, 0640)
				case "lock":
					old := filepath.Join(dir, lockName)
					if e := os.Rename(old, old+".replaced"); e != nil {
						return e
					}
					return os.WriteFile(old, nil, 0640)
				case "ancestor":
					if e := os.Rename(dir, dir+".moved"); e != nil {
						return e
					}
					t.Cleanup(func() { os.RemoveAll(dir + ".moved") })
					return os.Mkdir(dir, 0750)
				case "candidate":
					entries, _ := os.ReadDir(dir)
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), candidatePrefix) {
							return os.WriteFile(filepath.Join(dir, entry.Name()), changed, 0640)
						}
					}
				}
				return nil
			}
			r, e := diskMutate(b)
			if e == nil || r.Save != NotSaved {
				t.Fatalf("race accepted %+v %v", r, e)
			}
		})
	}
}

func TestFilesystemBackupsBoundedAndHostilePrefixNotRemoved(t *testing.T) {
	b, dir := diskBackend(t)
	for i := 0; i < 14; i++ {
		raw, e := b.Read(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		_, rev := Revisions(raw)
		r, e := b.Mutate(context.Background(), rev, SetFallback{Group: "alpha"})
		if e != nil || r.Save != Saved {
			t.Fatalf("iteration %d %+v %v", i, r, e)
		}
	}
	entries, _ := os.ReadDir(dir)
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupPrefix) {
			count++
		}
	}
	if count != maxBackups {
		t.Fatalf("backup retention %d", count)
	}
	hostile := filepath.Join(dir, backupPrefix+strings.Repeat("a", 32))
	if e := os.Symlink(configName, hostile); e != nil {
		t.Fatal(e)
	}
	raw, _ := b.Read(context.Background())
	_, rev := Revisions(raw)
	r, e := b.Mutate(context.Background(), rev, SetFallback{Group: "beta"})
	if e == nil || r.Save != NotSaved {
		t.Fatalf("hostile prefix accepted %+v %v", r, e)
	}
	if _, e = os.Lstat(hostile); e != nil {
		t.Fatal("hostile object silently deleted")
	}
}

func TestFilesystemAbsentValidatorCannotConstructBackend(t *testing.T) {
	if _, e := NewBackend(0, nil, "build", func() error { return nil }); !errors.Is(e, ErrValidatorUnavailable) {
		t.Fatal(e)
	}
	worker := workerFunc(func(_ context.Context, b Binding, old, next []byte) (Verdict, error) {
		return Verdict{Binding: b, Approved: true}, nil
	})
	if _, e := NewBackend(0, worker, "build", nil); !errors.Is(e, ErrAdmissionUnavailable) {
		t.Fatalf("production constructor admitted without authority gate: %v", e)
	}
}
