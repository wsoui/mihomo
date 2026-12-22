//go:build linux

package wire

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestKernelPeerCredentials(t *testing.T) {
	if os.Getenv("FIVEGPN_PEER_HELPER") == "1" {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Getenv("FIVEGPN_TEST_SOCKET"), Net: "unix"})
		if err != nil {
			os.Exit(81)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if RequireUID(conn, 0) != nil {
			os.Exit(82)
		}
		if Write(conn, struct {
			UID int `json:"uid"`
		}{os.Geteuid()}, 1024) != nil {
			os.Exit(83)
		}
		conn.CloseWrite()
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("cross-UID probe requires disposable root test environment")
	}
	dir, err := os.MkdirTemp("", "5gpn-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	// Copy only this synthetic test executable, never config/credentials/assets.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	helper := filepath.Join(dir, "helper")
	dst, err := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err = dst.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	uid := uint32(65534)
	cmd := exec.Command(helper, "-test.run=^TestKernelPeerCredentials$")
	cmd.Env = []string{"FIVEGPN_PEER_HELPER=1", "FIVEGPN_TEST_SOCKET=" + path}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	got, err := PeerUID(conn)
	if err != nil || got != uid {
		t.Fatalf("kernel UID %d %v", got, err)
	}
	if RequireUID(conn, 0) == nil {
		t.Fatal("wrong UID accepted")
	}
	if RequireUID(conn, uid) != nil {
		t.Fatal("exact UID rejected")
	}
	var reply struct {
		UID int `json:"uid"`
	}
	if err = Read(conn, &reply, 1024); err != nil {
		t.Fatal(err)
	}
	if reply.UID != int(uid) {
		t.Fatal("helper did not drop UID: " + strconv.Itoa(reply.UID))
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
