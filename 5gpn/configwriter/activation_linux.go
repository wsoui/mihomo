//go:build linux

package configwriter

import (
	"encoding/binary"
	"github.com/mdlayher/netlink"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// admitListener checks a service-manager-provided descriptor, never creates,
// unlinks, chmods or adopts a caller-selected endpoint. The trusted service
// manager must supply the actual current path's socket (not a stale unlinked fd).
func admitListener(listener *net.UnixListener, path string, gid uint32) error {
	if os.Geteuid() != 0 || listener == nil || !filepath.IsAbs(path) {
		return ErrBrokerPeer
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrBrokerPeer
	}
	defer func() { unix.Close(fd) }()
	parts := strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/")
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			next, e := unix.Openat(fd, parts[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if e != nil {
				return ErrBrokerPeer
			}
			unix.Close(fd)
			fd = next
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || noACL(fd) != nil {
			return ErrBrokerPeer
		}
		if i == len(parts)-1 && (st.Gid != gid || st.Mode&07777 != 0750) {
			return ErrBrokerPeer
		}
	}
	var st unix.Stat_t
	if unix.Fstatat(fd, filepath.Base(path), &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Gid != gid || st.Mode&07777 != 0660 || st.Nlink != 1 {
		return ErrBrokerPeer
	}
	// Socket inodes cannot be opened for fgetxattr. lgetxattr examines the
	// immutable-to-service directory entry without following a symlink.
	for _, key := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, e := unix.Lgetxattr(path, key, nil)
		if e != unix.ENODATA && e != unix.ENOTSUP {
			return ErrBrokerPeer
		}
	}
	raw, err := listener.SyscallConn()
	if err != nil {
		return ErrBrokerPeer
	}
	ok := false
	var socketStat unix.Stat_t
	err = raw.Control(func(fd uintptr) {
		if unix.Fstat(int(fd), &socketStat) != nil {
			return
		}
		typ, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if e != nil || typ != unix.SOCK_STREAM {
			return
		}
		accept, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		if e != nil || accept != 1 {
			return
		}
		addr, e := unix.Getsockname(int(fd))
		if e != nil {
			return
		}
		u, valid := addr.(*unix.SockaddrUnix)
		ok = valid && u.Name == path
	})
	if err != nil || !ok {
		return ErrBrokerPeer
	}
	// Ask the kernel for this exact socketfs inode's bound VFS inode/device.
	// getsockname alone is insufficient after unlink/rebind or rename.
	if err := socketVFSMatches(socketStat.Ino, st); err != nil {
		return err
	}
	var after unix.Stat_t
	if unix.Fstatat(fd, filepath.Base(path), &after, unix.AT_SYMLINK_NOFOLLOW) != nil || !stableFile(&st, &after) {
		return ErrBrokerPeer
	}

	return nil
}

// ActivatedBroker consumes exactly systemd fd 3 only when addressed to this
// process. It neither changes environment nor searches alternative descriptors.
// The activation descriptor is consumed; FileListener duplicates it.
func ActivatedBroker(backend *Backend, peerUID, groupID uint32) (*Broker, error) {
	if backend == nil {
		return nil, ErrBrokerPeer
	}
	if backend.admission == nil {
		return nil, ErrAdmissionUnavailable
	}
	return activatedBrokerAt(backend, peerUID, groupID, BrokerSocket)
}
func activatedBrokerAt(backend *Backend, peerUID, groupID uint32, path string) (*Broker, error) {
	if backend == nil || peerUID == 0 || groupID == 0 {
		return nil, ErrBrokerPeer
	}
	if backend.admission == nil {
		return nil, ErrAdmissionUnavailable
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_FDNAMES") != "config-writer" {
		return nil, ErrBrokerPeer
	}
	f := os.NewFile(3, "config-writer")
	if f == nil {
		return nil, ErrBrokerPeer
	}
	// This function consumes the activation descriptor, successful or not.
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, ErrBrokerPeer
	}
	u, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return nil, ErrBrokerPeer
	}
	u.SetUnlinkOnClose(false)
	err = admitListener(u, path, groupID)
	b := &Broker{listener: u, backend: backend, peerUID: peerUID, endpoint: path, groupID: groupID}
	if err != nil {
		u.Close()
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

func socketVFSMatches(socketIno uint64, st unix.Stat_t) error {
	if socketIno > uint64(^uint32(0)) {
		return ErrBrokerPeer
	}
	conn, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return ErrBrokerPeer
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(time.Second)) != nil {
		return ErrBrokerPeer
	}
	req := make([]byte, 24)
	req[0] = unix.AF_UNIX
	binary.NativeEndian.PutUint32(req[4:8], ^uint32(0))
	binary.NativeEndian.PutUint32(req[8:12], uint32(socketIno))
	binary.NativeEndian.PutUint32(req[12:16], 2) // UDIAG_SHOW_VFS
	binary.NativeEndian.PutUint32(req[16:20], ^uint32(0))
	binary.NativeEndian.PutUint32(req[20:24], ^uint32(0))
	msgs, err := conn.Execute(netlink.Message{Header: netlink.Header{Type: 20, Flags: netlink.Request}, Data: req})
	if err != nil || len(msgs) != 1 {
		return ErrBrokerPeer
	}
	data := msgs[0].Data
	if len(data) < 16 || data[0] != unix.AF_UNIX || data[1] != unix.SOCK_STREAM || binary.NativeEndian.Uint32(data[4:8]) != uint32(socketIno) {
		return ErrBrokerPeer
	}
	attrs, err := netlink.UnmarshalAttributes(data[16:])
	if err != nil {
		return ErrBrokerPeer
	}
	found := false
	for _, a := range attrs {
		if a.Type != 1 {
			continue
		}
		if found || len(a.Data) != 8 {
			return ErrBrokerPeer
		}
		found = true
		ino := binary.NativeEndian.Uint32(a.Data[:4])
		dev := binary.NativeEndian.Uint32(a.Data[4:])
		// unix_diag_vfs exports the internal 12-bit-major/20-bit-minor dev_t.
		major, minor := unix.Major(st.Dev), unix.Minor(st.Dev)
		encoded := (major << 20) | minor
		if ino != uint32(st.Ino) || dev != encoded {
			return ErrBrokerPeer
		}
	}
	if !found {
		return ErrBrokerPeer
	}
	return nil
}
