//go:build linux

package wire

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

var ErrPeer = errors.New("unexpected Unix peer identity")

// PeerUID uses the accepted/connected kernel socket, never a JSON PID or group.
func PeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, ErrPeer
	}
	var uid uint32
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			inner = e
			return
		}
		uid = cred.Uid
	})
	if err != nil || inner != nil {
		return 0, ErrPeer
	}
	return uid, nil
}
func RequireUID(conn *net.UnixConn, expected uint32) error {
	uid, err := PeerUID(conn)
	if err != nil || uid != expected {
		return ErrPeer
	}
	return nil
}
