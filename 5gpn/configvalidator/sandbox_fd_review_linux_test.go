//go:build linux

package configvalidator

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// runWorkerFDReviewHelper is called only in the disposable live-connection
// helper. In particular, neither runtime descriptor mutations nor a syscall
// seal can escape into the parent test runtime.
func runWorkerFDReviewHelper(mode string, conn *net.UnixConn, path string, uid uint32) bool {
	switch mode {
	case "conn-concurrent-close", "conn-concurrent-cancel":
		reviewConcurrentFDClose(mode, conn, path, uid)
	case "conn-missing-epoll", "conn-missing-eventfd", "conn-missing-pair", "conn-eventfd-blocking":
		reviewRuntimeFDMutation(mode, conn, path, uid)
	default:
		return false
	}
	return true
}

func reviewFDRequire(ok bool) {
	if !ok {
		os.Exit(92)
	}
}

// The outer Control is a test-only lifetime barrier using exactly the same
// RawConn mechanism as verifyConnectedFDs. Once a second Control observes
// net.ErrClosed, Close has committed to closing but cannot release/reuse the
// exact descriptor until this barrier returns. No timing sleeps or presumed
// scheduling order are used. This exercises the census primitive while close
// is pending, and the real verifier on both sides of close; it does not pretend
// to insert a hook inside the production verifier's Control callback.
func reviewConcurrentFDClose(mode string, conn *net.UnixConn, path string, uid uint32) {
	reviewFDRequire(verifyConnectedFDs(conn, path, uid) == nil)
	raw, err := conn.SyscallConn()
	reviewFDRequire(err == nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, finished := make(chan struct{}), make(chan error, 1)
	closeConn := func() {
		close(started)
		finished <- conn.Close()
	}
	stop := func() {}
	if mode == "conn-concurrent-cancel" {
		stop = afterCancel(ctx, closeConn)
	}
	defer stop()
	end := time.NewTimer(3 * time.Second)
	defer end.Stop()
	fdNumber := -1
	err = raw.Control(func(fd uintptr) {
		fdNumber = int(fd)
		var before unix.Stat_t
		reviewFDRequire(unix.Fstat(fdNumber, &before) == nil)
		if mode == "conn-concurrent-cancel" {
			cancel()
		} else {
			go closeConn()
		}
		select {
		case <-started:
		case <-end.C:
			os.Exit(93)
		}
		for {
			// A successful probe may race the beginning of Close. Its
			// callback cannot mutate descriptors and is immediately released.
			err := raw.Control(func(uintptr) {})
			if errors.Is(err, net.ErrClosed) {
				break
			}
			reviewFDRequire(err == nil)
			select {
			case <-end.C:
				os.Exit(94)
			default:
			}
			runtime.Gosched()
		}
		select {
		case <-finished:
			// Close must still be waiting for our exact live reference.
			os.Exit(95)
		default:
		}
		reviewFDRequire(censusWorkerFDs(fdNumber) == nil)
		var after unix.Stat_t
		reviewFDRequire(unix.Fstat(fdNumber, &after) == nil && before.Dev == after.Dev && before.Ino == after.Ino && after.Mode&unix.S_IFMT == unix.S_IFSOCK)
		// New admissions cannot acquire the closing netFD even though the
		// existing Control reference keeps its kernel socket alive.
		reviewFDRequire(errors.Is(verifyConnectedFDs(conn, path, uid), ErrSandbox))
	})
	reviewFDRequire(err == nil)
	select {
	case err := <-finished:
		reviewFDRequire(err == nil)
	case <-end.C:
		os.Exit(96)
	}
	stop() // join the cancellation callback before checking the closed state
	var st unix.Stat_t
	reviewFDRequire(unix.Fstat(fdNumber, &st) == unix.EBADF)
	reviewFDRequire(errors.Is(verifyConnectedFDs(conn, path, uid), ErrSandbox))
	reviewFDRequire(errors.Is(censusWorkerFDs(fdNumber), ErrSandbox))
}

func reviewRuntimeFDMutation(mode string, conn *net.UnixConn, path string, uid uint32) {
	// Descriptor identity and the mutation expectations are explicitly pinned
	// to the reviewed runtime on both supported architectures, including in
	// race builds (whose production static ABI admission must remain false).
	reviewFDRequire(runtime.Version() == "go1.25.0" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"))
	reviewFDRequire(verifyConnectedFDs(conn, path, uid) == nil)
	names, err := os.ReadDir("/proc/self/fd")
	reviewFDRequire(err == nil)
	epoll, event := -1, -1
	for _, name := range names {
		fd, err := strconv.Atoi(name.Name())
		reviewFDRequire(err == nil)
		if !runtimePollDescriptor(uintptr(fd)) {
			continue
		}
		link, err := os.Readlink("/proc/self/fd/" + name.Name())
		reviewFDRequire(err == nil)
		switch link {
		case "anon_inode:[eventpoll]":
			reviewFDRequire(epoll == -1)
			epoll = fd
		case "anon_inode:[eventfd]":
			reviewFDRequire(event == -1)
			event = fd
		default:
			os.Exit(97)
		}
	}
	reviewFDRequire(epoll >= 3 && event >= 3 && epoll != event)
	censusExact := func() error {
		raw, err := conn.SyscallConn()
		reviewFDRequire(err == nil)
		result := ErrSandbox
		err = raw.Control(func(fd uintptr) { result = censusWorkerFDs(int(fd)) })
		reviewFDRequire(err == nil)
		return result
	}
	reviewFDRequire(censusExact() == nil)
	if mode == "conn-eventfd-blocking" {
		flags, err := unix.FcntlInt(uintptr(event), unix.F_GETFL, 0)
		reviewFDRequire(err == nil && flags&unix.O_NONBLOCK != 0)
		_, err = unix.FcntlInt(uintptr(event), unix.F_SETFL, flags & ^unix.O_NONBLOCK)
		reviewFDRequire(err == nil)
		mutated, err := unix.FcntlInt(uintptr(event), unix.F_GETFL, 0)
		reviewFDRequire(err == nil && mutated&unix.O_NONBLOCK == 0 && runtimePollDescriptor(uintptr(event)))
		reviewFDRequire(errors.Is(censusExact(), ErrSandbox))
		reviewFDRequire(errors.Is(verifyConnectedFDs(conn, path, uid), ErrSandbox))
		_, err = unix.FcntlInt(uintptr(event), unix.F_SETFL, flags)
		reviewFDRequire(err == nil)
		reviewFDRequire(verifyConnectedFDs(conn, path, uid) == nil)
		return
	}
	// No duplicate backups are retained: those would themselves make the
	// census reject and could mask a missing-pair regression. After closing
	// runtime-owned FDs, run only the bounded checks and exit immediately;
	// never return a damaged poller to testing or defer connection cleanup.
	if mode == "conn-missing-epoll" || mode == "conn-missing-pair" {
		reviewFDRequire(unix.Close(epoll) == nil)
	}
	if mode == "conn-missing-eventfd" || mode == "conn-missing-pair" {
		reviewFDRequire(unix.Close(event) == nil)
	}
	// Include the exact socket so rejection cannot be explained merely by
	// an unexpected live connection in the early (-1) census.
	reviewFDRequire(errors.Is(censusExact(), ErrSandbox))
	reviewFDRequire(errors.Is(verifyConnectedFDs(conn, path, uid), ErrSandbox))
	os.Exit(0)
}
