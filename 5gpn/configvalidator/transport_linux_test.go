//go:build linux

package configvalidator

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

func TestReverseTransportRejectsWrongUIDAndCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "socket")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wrong := uint32(os.Geteuid() + 1)
	if wrong == 0 {
		wrong = 1
	}
	reverse := ReverseValidator{Listener: ln, WorkerUID: wrong, Dialect: "test-build"}
	done := make(chan error, 1)
	go func() {
		_, e := reverse.Validate(context.Background(), Request{Binding: Binding{Dialect: "test-build"}})
		done <- e
	}()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if e := <-done; !errors.Is(e, wire.ErrPeer) {
		t.Fatalf("wrong peer accepted: %v", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err = reverse.Validate(ctx, Request{Binding: Binding{Dialect: "test-build"}}); err == nil {
		t.Fatal("missing worker timeout accepted")
	}
}
func TestWorkerRealSocketFailsClosedWithoutSemanticApproval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "socket")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() { done <- serveOneAt(context.Background(), path, "test-build", uint32(os.Geteuid())) }()
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	raw := []byte("proxies: [{name: alpha, type: http}]\n")
	op := []byte(`{"Kind":"fallback.set"}`)
	r := Request{Baseline: raw, Candidate: raw, Operation: op}
	r.Binding = Binding{Baseline: digest(raw), Candidate: digest(raw), Operation: digest(op), Policy: Policy, Dialect: "test-build"}
	if err = wire.Write(conn, r, InternalFrame); err != nil {
		t.Fatal(err)
	}
	conn.CloseWrite()
	var reply response
	if err = wire.Read(conn, &reply, VerdictFrame); err != nil {
		t.Fatal(err)
	}
	if reply.Error == "" || reply.Verdict.Approved {
		t.Fatal("incomplete worker approved")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	// This exercises bytes and peer credentials, not ServeOne's sandbox admission.
}
func TestWorkerSandboxAdmissionFailsInOrdinaryTestProcess(t *testing.T) {
	if err := VerifySandbox(); !errors.Is(err, ErrSandbox) {
		t.Fatalf("ordinary process passed sandbox: %v", err)
	}
}

func TestReverseValidatorRejectsConcurrentUseAndPreCancellation(t *testing.T) {
	v := ReverseValidator{}
	v.mu.Lock()
	if _, err := v.Validate(context.Background(), Request{}); err == nil || err.Error() != "validator busy" {
		t.Fatalf("concurrent use: %v", err)
	}
	v.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Validate(ctx, Request{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancellation: %v", err)
	}
}

func TestCancellationCallbackIsJoined(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	release := make(chan struct{})
	joined := make(chan struct{})
	stop := afterCancel(ctx, func() { close(started); <-release })
	cancel()
	<-started
	go func() { stop(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("returned with callback still running")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("callback not joined")
	}
}

// This is a deliberately synthetic unprivileged wire peer. Its positive reply
// proves exact-UID transport/binding handling only, not semantic validation or
// VerifySandbox admission, and it cannot be selected by production startup.
func TestReverseCrossUIDVerdictBinding(t *testing.T) {
	if mode := os.Getenv("FIVEGPN_REVERSE_HELPER"); mode != "" {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Getenv("FIVEGPN_TEST_SOCKET"), Net: "unix"})
		if err != nil {
			os.Exit(81)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		if wire.RequireUID(conn, 0) != nil {
			os.Exit(82)
		}
		var req Request
		if wire.Read(conn, &req, InternalFrame) != nil {
			os.Exit(83)
		}
		if mode == "stall" {
			var b [1]byte
			conn.Read(b[:])
			os.Exit(0)
		}
		verdict := Verdict{Binding: req.Binding, Approved: true, Scope: "synthetic-test-only"}
		switch mode {
		case "hash":
			verdict.Binding.Candidate = "forged"
		case "build":
			verdict.Binding.Dialect = "forged"
		case "negative":
			verdict.Approved = false
		case "malformed":
			conn.Write([]byte{0, 0, 0, 0})
			conn.CloseWrite()
			os.Exit(0)
		}
		if wire.Write(conn, response{Verdict: verdict}, VerdictFrame) != nil {
			os.Exit(84)
		}
		conn.CloseWrite()
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("cross-UID acceptance requires disposable root test environment")
	}
	dir, err := os.MkdirTemp("", "5gpn-reverse-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(exe)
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
		dst.Close()
		t.Fatal(err)
	}
	if err = dst.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"accepted", "hash", "build", "negative", "malformed", "stall"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(dir, mode+".sock")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if err = os.Chmod(path, 0666); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(helper, "-test.run=^TestReverseCrossUIDVerdictBinding$")
			cmd.Env = []string{"FIVEGPN_REVERSE_HELPER=" + mode, "FIVEGPN_TEST_SOCKET=" + path}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			reverse := ReverseValidator{Listener: ln, WorkerUID: 65534, Dialect: "test-build"}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if mode == "stall" {
				ctx, cancel = context.WithTimeout(context.Background(), 250*time.Millisecond)
				defer cancel()
			}
			req := Request{Binding: Binding{Dialect: "test-build", Candidate: "candidate-test-hash"}, Baseline: []byte("baseline"), Candidate: []byte("candidate"), Operation: []byte("operation")}
			verdict, err := reverse.Validate(ctx, req)
			if mode == "accepted" {
				if err != nil || verdict.Binding != req.Binding {
					t.Fatalf("exact UID/binding rejected: %v", err)
				}
			} else if err == nil {
				t.Fatalf("%s peer accepted", mode)
			}
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
