//go:build linux

package main

import (
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const validatorDir = "/run/5gpn-config-validator"

func trustedParent(path string) error {
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer func() { _ = unix.Close(fd) }()
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
	for _, p := range parts {
		n, x := unix.Openat(fd, p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if x != nil {
			return x
		}
		unix.Close(fd)
		fd = n
		var s unix.Stat_t
		if unix.Fstat(fd, &s) != nil || s.Uid != 0 || s.Mode&0022 != 0 {
			return errors.New("untrusted runtime directory ancestor")
		}
		for _, key := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
			_, e := unix.Fgetxattr(fd, key, nil)
			if e != unix.ENODATA && e != unix.ENOTSUP {
				return errors.New("runtime directory ACL rejected")
			}
		}
	}
	return nil
}
func listenReverse(path string, gid uint32) (*net.UnixListener, func(), error) {
	if os.Geteuid() != 0 || path != "/run/5gpn-config-validator/validate.sock" {
		return nil, nil, errors.New("invalid fixed reverse endpoint")
	}
	if e := trustedParent(validatorDir); e != nil {
		return nil, nil, e
	}
	var ds unix.Stat_t
	if unix.Stat(validatorDir, &ds) != nil || ds.Uid != 0 || ds.Gid != gid || ds.Mode&07777 != 0750 {
		return nil, nil, errors.New("reverse directory metadata mismatch")
	}
	// Fixed lifetime listener: never remove or adopt a preexisting pathname.
	if _, e := os.Lstat(path); e == nil {
		return nil, nil, errors.New("reverse socket already exists")
	} else if !os.IsNotExist(e) {
		return nil, nil, e
	}
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, nil, e
	}
	ln.SetUnlinkOnClose(false)
	if e = os.Chown(path, 0, int(gid)); e != nil {
		ln.Close()
		return nil, nil, e
	}
	if e = os.Chmod(path, 0660); e != nil {
		ln.Close()
		return nil, nil, e
	}
	var s unix.Stat_t
	if unix.Lstat(path, &s) != nil || s.Uid != 0 || s.Gid != gid || s.Mode&unix.S_IFMT != unix.S_IFSOCK || s.Mode&07777 != 0660 {
		ln.Close()
		return nil, nil, errors.New("reverse socket metadata mismatch")
	}
	ln.SetUnlinkOnClose(false)
	cleanup := func() {
		ln.Close()
		var now unix.Stat_t
		if unix.Lstat(path, &now) == nil && now.Dev == s.Dev && now.Ino == s.Ino {
			_ = unix.Unlink(path)
		}
	}
	return ln, cleanup, nil
}
