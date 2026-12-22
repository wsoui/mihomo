//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"strings"
	"time"
)

// Only systemd's readiness channel is taken from the manager environment; this
// is never a validator address, command, file path, UID, or request authority.
func notifyReady() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" || (!strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "@")) {
		return errors.New("systemd notification endpoint missing")
	}
	conn, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if e != nil {
		return e
	}
	defer conn.Close()
	if e = conn.SetWriteDeadline(time.Now().Add(time.Second)); e != nil {
		return e
	}
	_, e = conn.Write([]byte("READY=1"))
	return e
}
