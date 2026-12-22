//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const ReleaseControlDirectory = "/etc/5gpn/writer-release"
const releaseLockName = "publication.lock"
const releaseStateName = "active.json"

var ErrReleaseUnavailable = errors.New("trusted active release unavailable, changed or stale")

// ReleaseState is trusted publisher metadata, never a daemon RPC input. Every
// actual asset/runtime publication must hold ReleasePublication throughout its
// changes, rollback on failure and durable state publication. Generations must
// never be reused. A hash alone does not authenticate the asset source.
type ReleaseState struct {
	Version         int    `json:"version"`
	Dialect         string `json:"dialect"`
	CoreSHA256      string `json:"core_sha256"`
	AssetCatalog    string `json:"asset_catalog"`
	AssetGeneration string `json:"asset_generation"`
}

func (s ReleaseState) valid() bool {
	return s.Version == 1 && s.Dialect != "" && len(s.Dialect) <= 128 && validDigest256(s.CoreSHA256) && validDigest256(s.AssetCatalog) && validAssetGeneration(s.AssetGeneration)
}

type releaseControl struct {
	fs        *Backend
	directory unix.Stat_t
	lock      unix.Stat_t
	active    unix.Stat_t
	expected  ReleaseState
}
type releaseLease struct {
	control   *releaseControl
	dir, lock int
	state     unix.Stat_t
	expected  ReleaseState
}

func (l *releaseLease) close() {
	if l != nil {
		unix.Close(l.lock)
		unix.Close(l.dir)
	}
}

// No creation/adoption: a separately authorized bootstrap must provision the
// fixed directory and persistent lock inode offline, before either service.
func newReleaseControlAt(path string, expected ReleaseState) (*releaseControl, error) {
	if path == "" || path[0] != '/' {
		return nil, ErrReleaseUnavailable
	}
	if !expected.valid() {
		return nil, ErrReleaseUnavailable
	}
	c := &releaseControl{fs: &Backend{directory: path, gid: 0}, expected: expected}
	dir, err := c.openDirectory()
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, releaseLockName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrReleaseUnavailable
	}
	defer unix.Close(fd)
	if c.fs.fileMetadata(fd, &c.lock) != nil || c.lock.Size != 0 || c.fs.pathMatches(dir, releaseLockName, &c.lock) != nil || unix.Fstat(dir, &c.directory) != nil {
		return nil, ErrReleaseUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	lease, err := c.acquire(ctx, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer lease.close()
	if lease.expected != expected {
		return nil, ErrReleaseUnavailable
	}
	c.active = lease.state
	return c, nil
}
func (c *releaseControl) openDirectory() (int, error) {
	fd, err := c.fs.openDirectory()
	if err != nil {
		return -1, ErrReleaseUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Gid != 0 || st.Mode&07777 != 0750 {
		unix.Close(fd)
		return -1, ErrReleaseUnavailable
	}
	if c.directory.Ino != 0 && !sameInode(&c.directory, &st) {
		unix.Close(fd)
		return -1, ErrReleaseUnavailable
	}
	return fd, nil
}
func (c *releaseControl) readState(dir int) (ReleaseState, unix.Stat_t, error) {
	var state ReleaseState
	var st unix.Stat_t
	fd, err := unix.Openat(dir, releaseStateName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return state, st, ErrReleaseUnavailable
	}
	f := os.NewFile(uintptr(fd), releaseStateName)
	defer f.Close()
	if c.fs.fileMetadata(fd, &st) != nil || st.Size < 1 || st.Size > 2048 || c.fs.pathMatches(dir, releaseStateName, &st) != nil {
		return state, st, ErrReleaseUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2049))
	if err != nil || int64(len(raw)) != st.Size {
		return state, st, ErrReleaseUnavailable
	}
	var after unix.Stat_t
	if c.fs.fileMetadata(fd, &after) != nil || !stableFile(&st, &after) || c.fs.pathMatches(dir, releaseStateName, &after) != nil {
		return state, st, ErrReleaseUnavailable
	}
	if json.Unmarshal(raw, &state) != nil || !state.valid() {
		return state, st, ErrReleaseUnavailable
	}
	// Exact canonical comparison rejects unknown or duplicate keys and any
	// alternate representation accepted by the standard struct unmarshaller.
	canonical, _ := json.Marshal(state)
	if !bytes.Equal(raw, canonical) {
		return state, st, ErrReleaseUnavailable
	}
	return state, st, nil
}
func (c *releaseControl) acquire(ctx context.Context, mode int) (*releaseLease, error) {
	dir, err := c.openDirectory()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(dir, releaseLockName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		unix.Close(dir)
		return nil, ErrReleaseUnavailable
	}
	l := &releaseLease{control: c, dir: dir, lock: fd}
	fail := func() (*releaseLease, error) { l.close(); return nil, ErrReleaseUnavailable }
	var st unix.Stat_t
	if c.fs.fileMetadata(fd, &st) != nil || !stableFile(&c.lock, &st) || c.fs.pathMatches(dir, releaseLockName, &st) != nil {
		return fail()
	}
	if err = waitFlock(ctx, fd, mode); err != nil {
		l.close()
		return nil, err
	}
	if c.fs.fileMetadata(fd, &st) != nil || !stableFile(&c.lock, &st) || c.fs.pathMatches(dir, releaseLockName, &st) != nil {
		return fail()
	}
	l.expected, l.state, err = c.readState(dir)
	if err != nil || l.check() != nil {
		return fail()
	}
	return l, nil
}
func (l *releaseLease) check() error {
	c := l.control
	dir, err := c.openDirectory()
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if c.fs.fileMetadata(l.lock, &st) != nil || !stableFile(&c.lock, &st) || c.fs.pathMatches(dir, releaseLockName, &st) != nil {
		return ErrReleaseUnavailable
	}
	current, state, err := c.readState(dir)
	if err != nil || current != l.expected || !stableFile(&state, &l.state) {
		return ErrReleaseUnavailable
	}
	return nil
}
func (c *releaseControl) begin(ctx context.Context) (*releaseLease, error) {
	l, err := c.acquire(ctx, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	if l.expected != c.expected || !stableFile(&l.state, &c.active) {
		l.close()
		return nil, ErrReleaseUnavailable
	}
	return l, nil
}
func (b *Backend) beginRelease(ctx context.Context) (*releaseLease, error) {
	if b.release == nil {
		return nil, nil
	} // private disposable test / legacy read-only seam
	return b.release.begin(ctx)
}
func (b *Backend) checkRelease() error {
	if b.release == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	l, err := b.release.begin(ctx)
	if err != nil {
		return err
	}
	defer l.close()
	return l.check()
}

// ReleasePublication is a root-only, fixed-path exclusive publisher lease. It
// deliberately has no RPC, installer, asset-selected path or service controls.
// Acquire BEFORE changing any release resources; retain through durable updates
// and Publish. Failure must restore old resources before Close, or keep broker
// stopped. Cooperative publication is required; arbitrary root bypass is not fenced.
type ReleasePublication struct{ lease *releaseLease }

func AcquireReleasePublication(ctx context.Context, expected ReleaseState) (*ReleasePublication, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrReleaseUnavailable
	}
	c, err := newReleaseControlAt(ReleaseControlDirectory, expected)
	if err != nil {
		return nil, err
	}
	return c.publication(ctx)
}
func (c *releaseControl) publication(ctx context.Context) (*ReleasePublication, error) {
	l, err := c.acquire(ctx, unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	if l.expected != c.expected || !stableFile(&l.state, &c.active) {
		l.close()
		return nil, ErrReleaseUnavailable
	}
	return &ReleasePublication{lease: l}, nil
}
func (p *ReleasePublication) Close() {
	if p != nil && p.lease != nil {
		p.lease.close()
		p.lease = nil
	}
}

// Publish is metadata publication, not an asset installer. On a post-rename
// error its outcome is uncertain; never resume old resources/brokers blindly.
func (p *ReleasePublication) Publish(ctx context.Context, next ReleaseState) error {
	if p == nil || p.lease == nil || !next.valid() || next.AssetGeneration == p.lease.expected.AssetGeneration {
		return ErrReleaseUnavailable
	}
	l := p.lease
	c := l.control
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := l.check(); err != nil {
		return err
	}
	raw, _ := json.Marshal(next)
	name, err := randomName(".release-")
	if err != nil {
		return err
	}
	fd, err := unix.Openat(l.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	defer unix.Unlinkat(l.dir, name, 0)
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if unix.Fchown(fd, 0, 0) != nil || unix.Fchmod(fd, 0640) != nil || unix.Fsync(fd) != nil {
		return ErrReleaseUnavailable
	}
	// Reuse the existing private backend failpoint for disposable durability
	// tests. Production has no callback or request-controlled injection surface.
	if err = c.fs.point(ctx, "release.staged.fsynced"); err != nil {
		return err
	}
	if err = l.check(); err != nil {
		return err
	}
	if err = c.fs.point(ctx, "release.before_rename"); err != nil {
		return err
	}
	if unix.Renameat(l.dir, name, l.dir, releaseStateName) != nil {
		return ErrReleaseUnavailable
	}
	// From this point a failure/cancellation cannot imply unchanged metadata.
	// Keep the exclusive lease until the trusted publisher reconciles it.
	if err = c.fs.point(ctx, "release.renamed"); err != nil {
		return err
	}
	if unix.Fsync(l.dir) != nil {
		return ErrReleaseUnavailable
	}
	if err = c.fs.point(ctx, "release.directory.fsynced"); err != nil {
		return err
	}
	state, st, err := c.readState(l.dir)
	if err != nil || state != next {
		return ErrReleaseUnavailable
	}
	if err = c.fs.point(ctx, "release.published.readback"); err != nil {
		return err
	}
	l.expected, l.state = state, st
	return l.check()
}
