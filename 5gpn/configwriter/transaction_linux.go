//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ManagedConfigDirectory = "/etc/5gpn/mihomo"
	configName             = "config.yaml"
	lockName               = "config.yaml.5gpn-nodes.lock"
	backupPrefix           = ".5gpn-writer-backup-"
	candidatePrefix        = ".5gpn-writer-candidate-"
	maxBackups             = 10
	maxBackupBytes         = 160 << 20
	// A compromised service may create unrelated entries in the supported
	// sticky shared directory. Scan/work budgets bound root effort under lock.
	maxBackupScanEntries = 1024
	maxScannedBackups    = 64
	backupScanBatch      = 64
)

var (
	ErrBackupScanLimit        = errors.New("configuration backup scan budget exceeded")
	ErrUnsafeFilesystem       = errors.New("unsafe configuration filesystem metadata")
	ErrWriteFailed            = errors.New("configuration transaction failed before publication")
	ErrCommitUnknown          = errors.New("configuration publication durability or readback is uncertain")
	ErrAdmissionUnavailable   = errors.New("startup account admission check unavailable")
	ErrConfigCheckUnavailable = errors.New("full configuration check unavailable or rejected")
)

// Backend is a startup-bound filesystem capability, never an RPC parameter.
// NewBackend fixes the path. newBackendAt is private for disposable FS tests.
// It is not yet connected to production writers: coordinating all old writers
// and an independently isolated Validator is required before enabling writes.
type Backend struct {
	release         *releaseControl
	directory       string
	gid             uint32
	validator       Validator
	dialect         string
	coreSHA256      string
	assetCatalog    string
	assetGeneration string
	// admission is fixed at construction and never supplied by an RPC. The
	// test-only newBackendAt seam may leave it nil; production NewBackend may not.
	admission func() error
	failpoint func(string) error // tests only; nil in production
}

func (b *Backend) validatePlan(ctx context.Context, p *Plan) error {
	if b == nil || p == nil || b.assetCatalog == "" || b.assetGeneration == "" {
		return ErrValidatorUnavailable
	}
	return p.ValidateWithRelease(ctx, b.validator, b.dialect, b.assetCatalog, b.assetGeneration)
}

func NewBackend(groupID uint32, validator Validator, dialect string, admission func() error) (*Backend, error) {
	if validator == nil {
		return nil, ErrValidatorUnavailable
	}
	if admission == nil {
		return nil, ErrAdmissionUnavailable
	}
	b, err := newBackendAt(ManagedConfigDirectory, groupID, validator, dialect)
	if err != nil {
		return nil, err
	}
	b.admission = admission
	return b, nil
}

// NewBackendWithRelease adds independently coordinated runtime Core and asset
// pins. The legacy constructor intentionally has no mutation, preview or
// whole-config-check capability until release pins are supplied.
func NewBackendWithRelease(groupID uint32, validator Validator, dialect string, admission func() error, coreSHA256, assetCatalog, assetGeneration string) (*Backend, error) {
	if !validDigest256(coreSHA256) || !validDigest256(assetCatalog) || !validAssetGeneration(assetGeneration) {
		return nil, ErrValidatorUnavailable
	}
	b, err := NewBackend(groupID, validator, dialect, admission)
	if err != nil {
		return nil, err
	}
	c, err := newReleaseControlAt(ReleaseControlDirectory, ReleaseState{1, dialect, coreSHA256, assetCatalog, assetGeneration})
	if err != nil {
		return nil, err
	}
	b.release = c
	b.coreSHA256 = coreSHA256
	b.assetCatalog = assetCatalog
	b.assetGeneration = assetGeneration
	if pins, ok := validator.(trustedAssetPinProvider); ok {
		catalog, generation := pins.TrustedAssetPins()
		if catalog != assetCatalog || generation != assetGeneration {
			return nil, ErrValidatorUnavailable
		}
	} else {
		return nil, ErrValidatorUnavailable
	}
	return b, nil
}

// checkAdmission is a no-op only for private disposable-filesystem test
// backends. Every production backend is constructed with an immutable check.
func (b *Backend) checkAdmission() error {
	if b == nil {
		return ErrAdmissionUnavailable
	}
	if b.admission == nil { // private newBackendAt disposable-test seam
		return b.checkRelease()
	}
	if err := b.admission(); err != nil {
		return err
	}
	return b.checkRelease()
}

// checkConfig validates one exact supplied snapshot. It does not read or alter
// the managed configuration. Broker serialization and the startup account
// callback are shared with mutations; the worker request is the closed no-op
// config.validate operation bound to identical baseline/candidate bytes.
func (b *Backend) checkConfig(ctx context.Context, revision, coreSHA string, candidate []byte) (ConfigCheck, error) {
	if b == nil || b.coreSHA256 == "" || b.assetCatalog == "" || b.assetGeneration == "" || !validDigest256(coreSHA) || coreSHA != b.coreSHA256 || !fullRevision(revision) || digest(candidate) != revision || len(candidate) == 0 || len(candidate) > MaxConfigBytes {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	lease, err := b.beginRelease(ctx)
	if err != nil {
		return ConfigCheck{}, err
	}
	defer lease.close()
	worker, ok := b.validator.(fullConfigCheckValidator)
	if !ok {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	if err := ctx.Err(); err != nil {
		return ConfigCheck{}, err
	}
	if err := b.checkAdmission(); err != nil {
		return ConfigCheck{}, err
	}
	op := []byte(`{"Kind":"config.validate","Payload":{}}`)
	binding := Binding{Baseline: revision, Candidate: revision, Operation: digest(op), Policy: Policy, Dialect: b.dialect, AssetCatalog: b.assetCatalog, AssetGeneration: b.assetGeneration}
	verdict, err := worker.ValidateConfig(ctx, binding, append([]byte(nil), candidate...), append([]byte(nil), op...))
	if err != nil || ctx.Err() != nil || !verdict.Approved || verdict.Binding != binding || verdict.Binding.AssetCatalog != b.assetCatalog || verdict.Binding.AssetGeneration != b.assetGeneration {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	if err = b.checkAdmission(); err != nil {
		return ConfigCheck{}, err
	}
	return ConfigCheck{Version: 1, Accepted: true, Revision: revision, CoreSHA256: b.coreSHA256, Scope: "full", CompatibilityComplete: true}, nil
}

func newBackendAt(directory string, gid uint32, validator Validator, dialect string) (*Backend, error) {
	if validator == nil || dialect == "" {
		return nil, ErrValidatorUnavailable
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
		return nil, ErrUnsafeFilesystem
	}
	b := &Backend{directory: directory, gid: gid, validator: validator, dialect: dialect}
	fd, err := b.openDirectory()
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return b, nil
}

// noACL rejects access/default ACLs even if their effective mask looks safe.
// A chmod-only check is insufficient for a directory containing low-trust data.
func noACL(fd int) error {
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, err := unix.Fgetxattr(fd, name, nil)
		if err == nil {
			return ErrUnsafeFilesystem
		}
		if !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return ErrUnsafeFilesystem
		}
	}
	return nil
}

func (b *Backend) openDirectory() (int, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrUnsafeFilesystem
	}
	parts := strings.Split(strings.TrimPrefix(b.directory, "/"), "/")
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			next, e := unix.Openat(fd, parts[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(fd)
			if e != nil {
				return -1, ErrUnsafeFilesystem
			}
			fd = next
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || noACL(fd) != nil {
			unix.Close(fd)
			return -1, ErrUnsafeFilesystem
		}
		// Ancestors must not be writable by any non-root identity. The exact leaf
		// may be a managed sticky/setgid root:service state directory (03770).
		if i == len(parts)-1 && st.Mode&0022 != 0 {
			if st.Gid != b.gid || st.Mode&07777 != 03770 {
				unix.Close(fd)
				return -1, ErrUnsafeFilesystem
			}
		} else if st.Mode&0022 != 0 {
			unix.Close(fd)
			return -1, ErrUnsafeFilesystem
		}
	}
	return fd, nil
}

func sameInode(a, b *unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }
func stableFile(a, b *unix.Stat_t) bool {
	return sameInode(a, b) && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func (b *Backend) fileMetadata(fd int, st *unix.Stat_t) error {
	if unix.Fstat(fd, st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != 0 || st.Gid != b.gid || st.Mode&07777 != 0640 || noACL(fd) != nil {
		return ErrUnsafeFilesystem
	}
	return nil
}
func (b *Backend) pathMatches(dir int, name string, st *unix.Stat_t) error {
	var at unix.Stat_t
	if unix.Fstatat(dir, name, &at, unix.AT_SYMLINK_NOFOLLOW) != nil || !stableFile(st, &at) {
		return ErrUnsafeFilesystem
	}
	return nil
}
func (b *Backend) readFile(dir int, name string) ([]byte, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, st, ErrUnsafeFilesystem
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = b.fileMetadata(fd, &st); err != nil {
		return nil, st, err
	}
	if st.Size < 1 || st.Size > MaxConfigBytes {
		return nil, st, ErrUnsafeFilesystem
	}
	if err = b.pathMatches(dir, name, &st); err != nil {
		return nil, st, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil || len(raw) > MaxConfigBytes || int64(len(raw)) != st.Size {
		return nil, st, ErrUnsafeFilesystem
	}
	var after unix.Stat_t
	if b.fileMetadata(fd, &after) != nil || !stableFile(&st, &after) || b.pathMatches(dir, name, &after) != nil {
		return nil, st, ErrUnsafeFilesystem
	}
	return raw, after, nil
}
func (b *Backend) verifyDirectory(dir int) error {
	again, err := b.openDirectory()
	if err != nil {
		return err
	}
	defer unix.Close(again)
	var a, c unix.Stat_t
	if unix.Fstat(dir, &a) != nil || unix.Fstat(again, &c) != nil || !sameInode(&a, &c) {
		return ErrUnsafeFilesystem
	}
	return nil
}

func (b *Backend) acquire(ctx context.Context, dir int) (int, error) {
	// Never follow, chmod or chown an existing entry. A service-created lock
	// requires explicit offline migration, not automatic adoption.
	// Publish a fully initialized lock inode with renameat2(RENAME_NOREPLACE), never expose a
	// transient 0600/wrong-group fixed lock during concurrent first use.
	fd, err := unix.Openat(dir, lockName, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		name, e := randomName(".5gpn-writer-lock-init-")
		if e != nil {
			return -1, e
		}
		fd, err = unix.Openat(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return -1, ErrWriteFailed
		}
		if unix.Fchown(fd, 0, int(b.gid)) != nil || unix.Fchmod(fd, 0640) != nil || unix.Fsync(fd) != nil {
			unix.Close(fd)
			unix.Unlinkat(dir, name, 0)
			return -1, ErrWriteFailed
		}
		err = unix.Renameat2(dir, name, dir, lockName, unix.RENAME_NOREPLACE)
		unix.Close(fd)
		if err != nil {
			unix.Unlinkat(dir, name, 0)
		}
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, ErrWriteFailed
		}
		if unix.Fsync(dir) != nil {
			return -1, ErrWriteFailed
		}
		fd, err = unix.Openat(dir, lockName, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	}
	if err != nil {
		return -1, ErrUnsafeFilesystem
	}
	var st unix.Stat_t
	if b.fileMetadata(fd, &st) != nil {
		unix.Close(fd)
		return -1, ErrUnsafeFilesystem
	}
	if err = waitFlock(ctx, fd, unix.LOCK_EX); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if b.fileMetadata(fd, &st) != nil || b.pathMatches(dir, lockName, &st) != nil {
		unix.Close(fd)
		return -1, ErrUnsafeFilesystem
	}
	return fd, nil
}
func (b *Backend) point(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.failpoint != nil {
		return b.failpoint(name)
	}
	return nil
}

// Read returns only a verified fixed snapshot. Do not expose the full snapshot
// on the daemon RPC; nodes/fallback views must project it inside the broker.
func (b *Backend) Read(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := b.checkAdmission(); err != nil {
		return nil, err
	}
	lease, err := b.beginRelease(ctx)
	if err != nil {
		return nil, err
	}
	defer lease.close()
	dir, err := b.openDirectory()
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	lock, err := b.acquire(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(lock)
	if err = b.checkAdmission(); err != nil {
		return nil, err
	}
	raw, _, err := b.readFile(dir, configName)
	if err != nil {
		return nil, err
	}
	if err = b.verifyDirectory(dir); err != nil {
		return nil, err
	}
	if err = b.checkAdmission(); err != nil {
		return nil, err
	}
	return raw, nil
}

func randomName(prefix string) (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", ErrWriteFailed
	}
	return prefix + hex.EncodeToString(id[:]), nil
}

func (b *Backend) stage(ctx context.Context, dir int, prefix string, raw []byte, kind string) (name string, err error) {
	name, err = randomName(prefix)
	if err != nil {
		return "", err
	}
	fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return "", ErrWriteFailed
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() {
		f.Close()
		if err != nil {
			unix.Unlinkat(dir, name, 0)
		}
	}()
	if err = b.point(ctx, kind+".created"); err != nil {
		return name, err
	}
	if _, err = f.Write(raw); err != nil {
		return name, ErrWriteFailed
	}
	if err = b.point(ctx, kind+".written"); err != nil {
		return name, err
	}
	if unix.Fchown(fd, 0, int(b.gid)) != nil || unix.Fchmod(fd, 0640) != nil {
		return name, ErrWriteFailed
	}
	if err = b.point(ctx, kind+".metadata"); err != nil {
		return name, err
	}
	if unix.Fsync(fd) != nil {
		return name, ErrWriteFailed
	}
	if err = b.point(ctx, kind+".fsynced"); err != nil {
		return name, err
	}
	check, _, e := b.readFile(dir, name)
	if e != nil || !bytes.Equal(check, raw) {
		return name, ErrWriteFailed
	}
	if err = b.point(ctx, kind+".readback"); err != nil {
		return name, err
	}
	return name, nil
}

// prune only touches exactly named, verified broker-owned regular backups.
// It never adopts/cleans malicious prefix entries or abandoned candidate files.
func (b *Backend) prune(ctx context.Context, dir int) error {
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrWriteFailed
	}
	f := os.NewFile(uintptr(fd), "backups")
	defer f.Close()
	type backup struct {
		name  string
		mtime unix.Timespec
		size  int64
	}
	var backups []backup
	var total int64
	scanned := 0
	for {
		if err := b.point(ctx, "backups.scan"); err != nil {
			return err
		}
		// Readdirnames keeps only this bounded batch, not arbitrary DirEntry
		// metadata or all unrelated daemon-state names in the directory.
		entries, readErr := f.Readdirnames(backupScanBatch)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return ErrWriteFailed
		}
		for _, name := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			scanned++
			if scanned > maxBackupScanEntries {
				return ErrBackupScanLimit
			}
			if !strings.HasPrefix(name, backupPrefix) {
				continue
			}
			suffix := strings.TrimPrefix(name, backupPrefix)
			if len(suffix) != 32 {
				continue
			}
			if _, err := hex.DecodeString(suffix); err != nil {
				continue
			}
			if len(backups) >= maxScannedBackups {
				return ErrBackupScanLimit
			}
			// Open then verify before retention decisions; hostile prefix entries abort
			// instead of being deleted or counted as known-good recovery copies.
			_, st, err := b.readFile(dir, name)
			if err != nil {
				return err
			}
			total += st.Size
			if total > maxBackupBytes+MaxConfigBytes {
				return ErrBackupScanLimit
			}
			backups = append(backups, backup{name, st.Mtim, st.Size})
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sort.Slice(backups, func(i, j int) bool {
		a, c := backups[i], backups[j]
		if a.mtime.Sec != c.mtime.Sec {
			return a.mtime.Sec < c.mtime.Sec
		}
		if a.mtime.Nsec != c.mtime.Nsec {
			return a.mtime.Nsec < c.mtime.Nsec
		}
		return a.name < c.name
	})
	for len(backups) >= maxBackups || total > maxBackupBytes-MaxConfigBytes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(backups) == 0 {
			return ErrWriteFailed
		}
		oldest := backups[0]
		backups = backups[1:]
		// Recheck immediately before unlink; directory sticky ownership plus common
		// lock prevents the unprivileged service replacing root-owned entries.
		if _, _, err := b.readFile(dir, oldest.name); err != nil {
			return err
		}
		if unix.Unlinkat(dir, oldest.name, 0) != nil {
			return ErrWriteFailed
		}
		total -= oldest.size
	}
	if unix.Fsync(dir) != nil {
		return ErrWriteFailed
	}
	return nil
}

// Mutate holds the common lock across the post-lock baseline, CAS, independent
// validation, scope proof and publication. It never applies/reloads runtime.
// An injected Validator in a unit test proves sequencing, not isolation.
func (b *Backend) Mutate(ctx context.Context, revision string, op Operation) (result Result, err error) {
	result = Result{Save: NotSaved, Runtime: RuntimeNotAttempted}
	lease, err := b.beginRelease(ctx)
	if err != nil {
		return result, err
	}
	defer lease.close()
	dir, err := b.openDirectory()
	if err != nil {
		return result, err
	}
	defer unix.Close(dir)
	lock, err := b.acquire(ctx, dir)
	if err != nil {
		return result, err
	}
	defer unix.Close(lock)
	if err = b.checkAdmission(); err != nil {
		return result, err
	}
	if err = b.point(ctx, "locked"); err != nil {
		return result, err
	}
	raw, baselineStat, err := b.readFile(dir, configName)
	if err != nil {
		return result, err
	}
	full, short := Revisions(raw)
	want := full
	if _, ok := op.(SetFallback); ok {
		want = short
	}
	if want != revision {
		return result, &RevisionConflictError{Current: full}
	}
	result.BaselineRevision = full
	if err = b.point(ctx, "read"); err != nil {
		return result, err
	}
	p, err := Prepare(raw, revision, op)
	if err != nil {
		return result, err
	}
	result.CandidateRevision = p.binding.Candidate
	if err = b.validatePlan(ctx, p); err != nil {
		return result, err
	}
	if err = b.checkAdmission(); err != nil {
		return result, err
	}
	if err = b.point(ctx, "validated"); err != nil {
		return result, err
	}
	if err = VerifyDelta(raw, p.candidate, p.op); err != nil {
		return result, err
	}
	if err = b.prune(ctx, dir); err != nil {
		return result, err
	}
	backup, err := b.stage(ctx, dir, backupPrefix, raw, "backup")
	if err != nil {
		return result, err
	}
	// Keep the verified baseline backup on all subsequent failures. It is not a
	// promise of runtime health, and is never automatically restored.
	_ = backup
	if unix.Fsync(dir) != nil {
		return result, ErrWriteFailed
	}
	if err = b.point(ctx, "backup.durable"); err != nil {
		return result, err
	}
	candidate, err := b.stage(ctx, dir, candidatePrefix, p.candidate, "candidate")
	if err != nil {
		return result, err
	}
	defer unix.Unlinkat(dir, candidate, 0)
	if err = b.point(ctx, "before_recheck"); err != nil {
		return result, err
	}
	if err = b.verifyDirectory(dir); err != nil {
		return result, err
	}
	var lockStat unix.Stat_t
	if b.fileMetadata(lock, &lockStat) != nil || b.pathMatches(dir, lockName, &lockStat) != nil {
		return result, ErrUnsafeFilesystem
	}
	current, currentStat, err := b.readFile(dir, configName)
	if err != nil {
		return result, err
	}
	if !stableFile(&baselineStat, &currentStat) || !bytes.Equal(raw, current) {
		return result, &RevisionConflictError{Current: digest(current)}
	}
	// Re-read the staged inode immediately before rename; neither a name alone
	// nor a worker verdict authorizes publishing altered bytes.
	staged, _, err := b.readFile(dir, candidate)
	if err != nil || !bytes.Equal(staged, p.candidate) {
		return result, ErrUnsafeFilesystem
	}
	if err = b.point(ctx, "before_rename"); err != nil {
		return result, err
	}
	// Final authority check is inside the shared transaction lock and directly
	// adjacent to publication. It cannot make arbitrary root account edits
	// atomic with rename; it does reject every observed local identity change.
	if err = b.checkAdmission(); err != nil {
		return result, err
	}
	if lease != nil {
		if err = lease.check(); err != nil {
			return result, err
		}
	}
	if err = unix.Renameat(dir, candidate, dir, configName); err != nil {
		return result, ErrWriteFailed
	}
	result.Save = CommitUnknown
	// No rollback from here. Once rename succeeds every uncertainty, including
	// cancellation, reports old/new digests and commit_unknown.
	if err = b.point(ctx, "renamed"); err != nil {
		return result, fmt.Errorf("%w: post-rename interruption", ErrCommitUnknown)
	}
	if unix.Fsync(dir) != nil {
		return result, ErrCommitUnknown
	}
	if err = b.point(ctx, "directory.fsynced"); err != nil {
		return result, ErrCommitUnknown
	}
	saved, _, err := b.readFile(dir, configName)
	if err != nil || !bytes.Equal(saved, p.candidate) || b.verifyDirectory(dir) != nil {
		return result, ErrCommitUnknown
	}
	if err = VerifyDelta(raw, saved, p.op); err != nil {
		return result, ErrCommitUnknown
	}
	if err = b.point(ctx, "published.readback"); err != nil {
		return result, ErrCommitUnknown
	}
	if lease != nil && lease.check() != nil {
		return result, ErrCommitUnknown
	}
	result.Save = Saved
	result.SavedRevision = digest(saved)
	return result, nil
}

func waitFlock(ctx context.Context, fd, mode int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(fd, mode|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return ErrWriteFailed
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}
