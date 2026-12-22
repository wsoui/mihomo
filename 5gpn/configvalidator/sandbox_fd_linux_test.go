//go:build linux

package configvalidator

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"golang.org/x/sys/unix"
)

// Helpers communicate solely through exit status. In particular stdout/stderr
// are /dev/null, not testing's usual output pipes (which are authority too).
func fdHelperCommand(t *testing.T, mode, path string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWorkerFDHelper$")
	cmd.Env = []string{"FIVEGPN_FD_HELPER=" + mode, "FIVEGPN_FD_SOCKET=" + path}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { null.Close() })
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	return cmd
}

func TestWorkerFDAdmission(t *testing.T) {
	for _, mode := range []string{
		"clean", "poller", "inherited-write", "inherited-read", "file-write", "file-read", "directory", "null-extra", "pipe", "socketpair",
		"epoll-cloexec", "epoll-inheritable", "eventfd-cloexec", "eventfd-inheritable", "poller-inheritable", "many",
		"stdin-file", "stdout-file", "stderr-file", "stdin-pipe", "stdout-socket", "stderr-zero", "stdio-opath", "stdio-closed",
	} {
		t.Run(mode, func(t *testing.T) {
			cmd := fdHelperCommand(t, mode, "")
			if strings.HasPrefix(mode, "inherited-") {
				path := filepath.Join(t.TempDir(), "inherited")
				if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				flags := os.O_RDONLY
				if mode == "inherited-write" {
					flags = os.O_WRONLY
				}
				f, err := os.OpenFile(path, flags, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				cmd.ExtraFiles = []*os.File{f}
			}
			if err := cmd.Run(); err != nil {
				t.Fatalf("%s helper: %v", mode, err)
			}
		})
	}
}

// Writable hostile stdio is tested separately from the helper's locally opened
// read-only fixtures. The parent verifies rejection has not written to the
// sentinel or sent bytes through the already-connected socket.
func TestWorkerFDAuthorityStdio(t *testing.T) {
	for _, mode := range []string{"stdout-inherited-sentinel", "stderr-inherited-sentinel"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sentinel")
			const original = "unchanged writable sentinel\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			cmd := fdHelperCommand(t, mode, "")
			if strings.HasPrefix(mode, "stdout") {
				cmd.Stdout = f
			} else {
				cmd.Stderr = f
			}
			if err := cmd.Run(); err != nil {
				t.Fatalf("writable stdio helper: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != original {
				t.Fatal("rejected worker wrote hostile stdio")
			}
		})
	}
	t.Run("stdout-inherited-socket", func(t *testing.T) {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		output := os.NewFile(uintptr(pair[0]), "hostile-stdout")
		defer output.Close()
		defer unix.Close(pair[1])
		cmd := fdHelperCommand(t, "stdout-inherited-socket", "")
		cmd.Stdout = output
		if err := cmd.Run(); err != nil {
			t.Fatalf("socket stdio helper: %v", err)
		}
		if err := output.Close(); err != nil {
			t.Fatal(err)
		}
		var buf [32]byte
		n, err := unix.Read(pair[1], buf[:])
		if n > 0 || (err != nil && err != unix.EAGAIN && err != unix.EWOULDBLOCK) {
			t.Fatalf("unexpected socket output: bytes=%d err=%v", n, err)
		}
	})
}

func TestWorkerFDLiveConnection(t *testing.T) {
	for _, mode := range []string{"conn", "conn-extra", "conn-wrong-path", "conn-wrong-uid", "conn-closed", "conn-nil", "conn-sealed", "transport-final", "conn-concurrent-close", "conn-concurrent-cancel", "conn-missing-epoll", "conn-missing-eventfd", "conn-missing-pair", "conn-eventfd-blocking"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "conn-sealed" && !workerFDABI() {
				t.Skip("post-seal execution requires pinned pure-Go worker ABI")
			}
			path := filepath.Join(t.TempDir(), "socket")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ln.SetDeadline(time.Now().Add(10 * time.Second))
			cmd := fdHelperCommand(t, mode, path)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			conn, err := ln.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if mode == "conn-extra" {
				extra, err := ln.AcceptUnix()
				if err != nil {
					t.Fatal(err)
				}
				defer extra.Close()
			}
			if mode == "conn-sealed" {
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				raw, op := []byte("proxies: [{name: alpha, type: http}]\n"), []byte(`{"Kind":"fallback.set"}`)
				req := Request{Baseline: raw, Candidate: raw, Operation: op, Binding: Binding{Baseline: digest(raw), Candidate: digest(raw), Operation: digest(op), Policy: Policy, Dialect: "fd-test"}}
				if err := wire.Write(conn, req, InternalFrame); err != nil {
					t.Fatal(err)
				}
				conn.CloseWrite()
				var reply response
				if err := wire.Read(conn, &reply, VerdictFrame); err != nil {
					t.Fatal(err)
				}
				if reply.Error == "" || reply.Verdict.Approved {
					t.Fatal("incomplete semantics must still decline after FD admission and seal")
				}
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("%s helper: %v", mode, err)
			}
		})
	}
}

func TestWorkerFDStaticRestriction(t *testing.T) {
	expectedABI := staticWorker && runtime.Version() == "go1.25.0" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	if workerFDABI() != expectedABI {
		t.Fatalf("worker ABI admission=%v, expected=%v (runtime=%s arch=%s static=%v)", workerFDABI(), expectedABI, runtime.Version(), runtime.GOARCH, staticWorker)
	}
	if !staticWorker {
		if !errors.Is(verifyInheritedFDs(), ErrSandbox) || !errors.Is(verifyWorkerConnectionFDs(nil), ErrSandbox) {
			t.Fatal("cgo worker admitted")
		}
	}
	if runtime.Version() != "go1.25.0" && workerFDABI() {
		t.Fatal("unreviewed runtime admitted")
	}
}

func TestWorkerFDHelper(t *testing.T) {
	mode := os.Getenv("FIVEGPN_FD_HELPER")
	if mode == "" {
		return
	}
	fail := func() { os.Exit(91) }
	must := func(err error) {
		if err != nil {
			fail()
		}
	}
	if mode == "stdout-inherited-sentinel" || mode == "stderr-inherited-sentinel" || mode == "stdout-inherited-socket" {
		if !errors.Is(censusWorkerFDs(-1), ErrSandbox) {
			fail()
		}
		os.Exit(0)
	}
	if mode == "transport-final" {
		// Explicitly bypass only the early mount/identity gate. The production
		// transport's final admission must reject this non-fixed endpoint before
		// reading any frame, even with sealing disabled in this test.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := serveOneWithAssetsAdmitted(ctx, os.Getenv("FIVEGPN_FD_SOCKET"), "fd-test", uint32(os.Geteuid()), false, nil, true)
		cancel()
		if !errors.Is(err, ErrSandbox) {
			fail()
		}
		os.Exit(0)
	}
	if strings.HasPrefix(mode, "conn") {
		path := os.Getenv("FIVEGPN_FD_SOCKET")
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		must(err)
		must(wire.RequireUID(conn, uint32(os.Geteuid())))
		must(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		// The production wrapper MUST reject our non-fixed endpoint, even root.
		if verifyWorkerConnectionFDs(conn) == nil {
			fail()
		}
		var extra *net.UnixConn
		if mode == "conn-extra" {
			extra, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			must(err)
			defer extra.Close()
		}
		uid := uint32(os.Geteuid())
		if runWorkerFDReviewHelper(mode, conn, path, uid) {
			os.Exit(0)
		}
		switch mode {
		case "conn-wrong-path":
			path += ".wrong"
		case "conn-wrong-uid":
			uid++
		case "conn-closed":
			must(conn.Close())
		case "conn-nil":
			conn = nil
		}
		err = verifyConnectedFDs(conn, path, uid)
		runtime.KeepAlive(extra) // finalizers must not remove the negative fixture before census
		if mode != "conn" && mode != "conn-sealed" {
			if !errors.Is(err, ErrSandbox) {
				fail()
			}
			os.Exit(0)
		}
		must(err)
		if mode == "conn-sealed" {
			must(sealWorker())
			var req Request
			must(wire.Read(conn, &req, InternalFrame))
			// Pure semantic validation only: no runtime adapter/config/provider/
			// credential constructors are linked into this exercised path.
			verdict, err := Validate(context.Background(), req)
			if err == nil || verdict.Approved {
				fail()
			}
			must(wire.Write(conn, response{Error: "validation rejected"}, VerdictFrame))
			must(conn.CloseWrite())
		}
		os.Exit(0)
	}

	if mode == "poller" || mode == "poller-inheritable" || strings.Contains(mode, "cloexec") || strings.Contains(mode, "inheritable") {
		// Force the real Go epoll/eventfd pair, then close just our temporary
		// pipe. Raw fixture epoll/eventfd descriptors can never impersonate it.
		r, w, err := os.Pipe()
		must(err)
		must(r.Close())
		must(w.Close())
	}
	fd := -1
	open := func(path string, flags int) int {
		f, err := unix.Open(path, flags, 0)
		must(err)
		return f
	}
	file := func(flags int) int { return open("/proc/self/exe", flags|unix.O_CLOEXEC) }
	pipe := func() int {
		var p [2]int
		must(unix.Pipe2(p[:], unix.O_CLOEXEC))
		must(unix.Close(p[1]))
		return p[0]
	}
	socket := func() int {
		p, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		must(err)
		must(unix.Close(p[1]))
		return p[0]
	}
	replaceStdio := func(source, target int) {
		must(unix.Dup3(source, target, 0))
		must(unix.Close(source))
	}
	switch mode {
	case "inherited-write", "inherited-read":
		fd = 3
	case "file-read":
		fd = file(unix.O_RDONLY)
	case "file-write":
		f, err := os.CreateTemp("", "fd-fixture-")
		must(err)
		must(os.Remove(f.Name()))
		fd = int(f.Fd())
		defer runtime.KeepAlive(f)
	case "directory":
		fd = open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	case "null-extra":
		fd = open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC)
	case "pipe":
		fd = pipe()
	case "socketpair":
		fd = socket()
	case "epoll-cloexec", "epoll-inheritable":
		flags := 0
		if mode == "epoll-cloexec" {
			flags = unix.EPOLL_CLOEXEC
		}
		var err error
		fd, err = unix.EpollCreate1(flags)
		must(err)
	case "eventfd-cloexec", "eventfd-inheritable":
		flags := unix.EFD_NONBLOCK
		if mode == "eventfd-cloexec" {
			flags |= unix.EFD_CLOEXEC
		}
		var err error
		fd, err = unix.Eventfd(0, flags)
		must(err)
	case "poller-inheritable":
		for i := 3; i < 32; i++ {
			if runtimePollDescriptor(uintptr(i)) {
				_, err := unix.FcntlInt(uintptr(i), unix.F_SETFD, 0)
				must(err)
				fd = i
				break
			}
		}
		if fd < 0 {
			fail()
		}
	case "many":
		// Proves rejection of excess authority, NOT enumeration count/byte
		// limit coverage: the first extra null descriptor already rejects.
		for i := 0; i < 70; i++ {
			fd = open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC)
		}
	case "stdin-file":
		replaceStdio(file(unix.O_RDONLY), 0)
	case "stdout-file":
		replaceStdio(file(unix.O_RDONLY), 1)
	case "stderr-file":
		replaceStdio(file(unix.O_RDONLY), 2)
	case "stdin-pipe":
		replaceStdio(pipe(), 0)
	case "stdout-socket":
		replaceStdio(socket(), 1)
	case "stderr-zero":
		replaceStdio(open("/dev/zero", unix.O_WRONLY|unix.O_CLOEXEC), 2)
	case "stdio-opath":
		replaceStdio(open("/dev/null", unix.O_PATH|unix.O_CLOEXEC), 0)
	case "stdio-closed":
		must(unix.Close(0))
	}
	err := censusWorkerFDs(-1)
	if mode == "clean" || mode == "poller" {
		must(err)
		if workerFDABI() {
			must(verifyInheritedFDs())
		}
	} else {
		if !errors.Is(err, ErrSandbox) {
			fail()
		}
		// Rejection must never blanket-close the unexpected inherited authority.
		if fd >= 0 {
			var st unix.Stat_t
			must(unix.Fstat(fd, &st))
		}
	}
	os.Exit(0)
}
