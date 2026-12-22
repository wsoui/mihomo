//go:build linux

package configwriter

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func TestListenerAdmission(t *testing.T) {
	_, dir := diskBackend(t)
	path := filepath.Join(dir, "admit.sock")
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ln.SetUnlinkOnClose(false)
	if e = os.Chmod(path, 0660); e != nil {
		t.Fatal(e)
	}
	gid := uint32(os.Getegid())
	if e = admitListener(ln, path, gid); e != nil {
		t.Fatalf("trusted disposable listener denied: %v", e)
	}
	for _, mode := range []os.FileMode{0600, 0666} {
		if e = os.Chmod(path, mode); e != nil {
			t.Fatal(e)
		}
		if admitListener(ln, path, gid) == nil {
			t.Fatalf("unsafe socket mode %o accepted", mode)
		}
	}
	os.Chmod(path, 0660)
	os.Chmod(dir, 0770)
	if admitListener(ln, path, gid) == nil {
		t.Fatal("writable parent accepted")
	}
	os.Chmod(dir, 0750)
	if admitListener(ln, path, gid+1) == nil {
		t.Fatal("wrong group accepted")
	}
	// Stale inode with same getsockname must not be adopted after unlink/rebind.
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	replacement, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer replacement.Close()
	os.Chmod(path, 0660)
	if admitListener(ln, path, gid) == nil {
		t.Fatal("stale listener accepted")
	}
	if e = admitListener(replacement, path, gid); e != nil {
		t.Fatalf("current VFS inode denied: %v", e)
	}
	if e = ln.Close(); e != nil {
		t.Fatal(e)
	}
	if e = admitListener(replacement, path, gid); e != nil {
		t.Fatalf("current listener rejected after stale close: %v", e)
	}
}
func TestListenerAdmissionRejectsRenamedDecoy(t *testing.T) {
	_, dir := diskBackend(t)
	path := filepath.Join(dir, "original.sock")
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ln.SetUnlinkOnClose(false)
	if e = os.Chmod(path, 0660); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, filepath.Join(dir, "moved.sock")); e != nil {
		t.Fatal(e)
	}
	decoy := filepath.Join(dir, "decoy.sock")
	other, e := net.ListenUnix("unix", &net.UnixAddr{Name: decoy, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	other.SetUnlinkOnClose(false)
	if e = os.Chmod(decoy, 0660); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(decoy, path); e != nil {
		t.Fatal(e)
	}
	if admitListener(ln, path, uint32(os.Getegid())) == nil {
		t.Fatal("pathname/VFS mismatch admitted")
	}
}

func TestActivationRequiresImmutableAdmission(t *testing.T) {
	if _, err := ActivatedBroker(&Backend{}, 65534, 65534); !errors.Is(err, ErrAdmissionUnavailable) {
		t.Fatalf("activation admitted absent startup gate: %v", err)
	}
}

func TestActivationRejectsUnaddressedDescriptors(t *testing.T) {
	t.Setenv("LISTEN_PID", "0")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "config-writer")
	if _, e := ActivatedBroker(nil, 65534, 65534); !errors.Is(e, ErrBrokerPeer) {
		t.Fatalf("activation admitted: %v", e)
	}
}

// Inherited fd 3 is exercised in a disposable root subprocess, never in the
// test runner and never against the deployment socket.
func TestActivatedDescriptor(t *testing.T) {
	if mode := os.Getenv("FIVEGPN_ACTIVATION_HELPER"); mode != "" {
		backend := &Backend{admission: func() error { return nil }} // private disposable activation fixture
		os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		os.Setenv("LISTEN_FDS", "1")
		os.Setenv("LISTEN_FDNAMES", "config-writer")
		if mode == "extra" {
			os.Setenv("LISTEN_FDS", "2")
		}
		if mode == "name" {
			os.Setenv("LISTEN_FDNAMES", "untrusted")
		}
		b, e := activatedBrokerAt(backend, 65534, 65534, os.Getenv("FIVEGPN_TEST_SOCKET"))
		if mode == "valid" {
			if e != nil || b == nil {
				os.Exit(81)
			}
			b.listener.Close()
		} else if e == nil {
			os.Exit(82)
		}
		os.Exit(0)
	}
	_, dir := diskBackend(t)
	if e := os.Chown(dir, 0, 65534); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "activated.sock")
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ln.SetUnlinkOnClose(false)
	if e = os.Chown(path, 0, 65534); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0660); e != nil {
		t.Fatal(e)
	}
	f, e := ln.File()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"valid", "extra", "name", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(exe, "-test.run=^TestActivatedDescriptor$")
			cmd.Env = append(os.Environ(), "FIVEGPN_ACTIVATION_HELPER="+mode, "FIVEGPN_TEST_SOCKET="+path)
			cmd.ExtraFiles = []*os.File{f}
			if mode == "pipe" {
				r, w, e := os.Pipe()
				if e != nil {
					t.Fatal(e)
				}
				defer r.Close()
				defer w.Close()
				cmd.ExtraFiles = []*os.File{r}
			}
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("%s: %v %s", mode, e, out)
			}
			if _, e := os.Lstat(path); e != nil {
				t.Fatal("activation removed socket", e)
			}
		})
	}
}
