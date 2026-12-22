//go:build linux

package configvalidator

import (
	"net"
	"runtime"
	"strconv"
	_ "unsafe" // required for the reviewed runtime descriptor identity hook

	"golang.org/x/sys/unix"
)

// Go 1.25.0 explicitly exports this linkname for existing external users. It
// identifies the actual runtime descriptors, not merely lookalike anon inodes.
// Re-review this ABI and the runtime's netpoll_epoll.go before changing the pin.
//
//go:linkname runtimePollDescriptor internal/poll.IsPollDescriptor
func runtimePollDescriptor(fd uintptr) bool

func workerFDABI() bool {
	return staticWorker && runtime.Version() == "go1.25.0" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

func verifyInheritedFDs() error {
	if !workerFDABI() {
		return ErrSandbox
	}
	return censusWorkerFDs(-1)
}

// verifyWorkerConnectionFDs has no path/UID/descriptor configuration surface.
// Control keeps the exact live netFD from being closed/reused during the census;
// File() would duplicate it and must never be used here.
func verifyWorkerConnectionFDs(conn *net.UnixConn) error {
	if !workerFDABI() {
		return ErrSandbox
	}
	return verifyConnectedFDs(conn, ReverseSocket, 0)
}

// The parameterized internal primitive is exercised with disposable test peers;
// production admission above always requires the fixed root broker endpoint.
func verifyConnectedFDs(conn *net.UnixConn, path string, uid uint32) error {
	if conn == nil {
		return ErrSandbox
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return ErrSandbox
	}
	result := ErrSandbox
	err = raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		if unix.Fstat(int(fd), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return
		}
		domain, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if e != nil || domain != unix.AF_UNIX {
			return
		}
		kind, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if e != nil || kind != unix.SOCK_STREAM {
			return
		}
		peer, e := unix.Getpeername(int(fd))
		addr, ok := peer.(*unix.SockaddrUnix)
		if e != nil || !ok || addr.Name != path {
			return
		}
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil || cred.Uid != uid {
			return
		}
		result = censusWorkerFDs(int(fd))
	})
	if err != nil {
		return ErrSandbox
	}
	return result
}

// censusWorkerFDs rejects authority rather than repairing it by closing unknown
// descriptors. The fixed, trusted one-shot worker must not concurrently open
// descriptors. No candidate input or runtime constructors run before this gate.
// The runtime pair may be absent before netpoll initialization, but never partial
// or duplicated. This is a bounded procfs census, not a scan up to RLIMIT_NOFILE.
func censusWorkerFDs(connFD int) error {
	dir, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrSandbox
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrSandbox
	}
	var buf [4096]byte
	var link [128]byte
	stdio, polls, events, own, connected, entries, bytes := 0, 0, 0, 0, 0, 0, 0
	seen := make(map[int]bool)
	for {
		n, e := unix.ReadDirent(dir, buf[:])
		if e != nil {
			return ErrSandbox
		}
		if n == 0 {
			break
		}
		bytes += n
		if bytes > 64<<10 {
			return ErrSandbox
		}
		consumed, _, names := unix.ParseDirent(buf[:n], -1, nil)
		if consumed != n {
			return ErrSandbox
		}
		for _, name := range names {
			entries++
			fd, e := strconv.Atoi(name)
			if e != nil || fd < 0 || strconv.Itoa(fd) != name || entries > 64 || seen[fd] {
				return ErrSandbox
			}
			seen[fd] = true
			var info unix.Stat_t
			if unix.Fstat(fd, &info) != nil {
				return ErrSandbox
			}
			flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if e != nil || flags&unix.O_PATH != 0 {
				return ErrSandbox
			}
			if fd <= 2 {
				if info.Mode&unix.S_IFMT != unix.S_IFCHR || info.Rdev != unix.Mkdev(1, 3) {
					return ErrSandbox
				}
				stdio |= 1 << fd
				continue
			}
			fdflags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			if e != nil || fdflags&unix.FD_CLOEXEC == 0 {
				return ErrSandbox
			}
			switch {
			case fd == dir:
				own++ // exact, still-open census descriptor; no broad directory exemption
			case fd == connFD:
				if info.Mode&unix.S_IFMT != unix.S_IFSOCK {
					return ErrSandbox
				}
				connected++
			case runtimePollDescriptor(uintptr(fd)):
				n, e := unix.Readlinkat(dir, name, link[:])
				if e != nil || n == len(link) {
					return ErrSandbox
				}
				switch string(link[:n]) {
				case "anon_inode:[eventpoll]":
					polls++
				case "anon_inode:[eventfd]":
					if flags&unix.O_NONBLOCK == 0 {
						return ErrSandbox
					}
					events++
				default:
					return ErrSandbox
				}
			default:
				return ErrSandbox
			}
		}
	}
	if stdio != 7 || own != 1 || polls != events || polls > 1 || (connFD >= 0 && (connected != 1 || polls != 1)) || (connFD < 0 && connected != 0) {
		return ErrSandbox
	}
	return nil
}
