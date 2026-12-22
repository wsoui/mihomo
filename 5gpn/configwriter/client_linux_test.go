//go:build linux

package configwriter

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

func TestClientExchangeStates(t *testing.T) {
	for _, mode := range []string{"saved", "rejected", "unknown", "dropped", "malformed", "stalled", "wrong-peer", "wrong-version", "wrong-id", "wrong-result-id", "mixed-read"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client.sock")
			ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, e := ln.AcceptUnix()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				if mode == "wrong-peer" {
					return
				}
				var req brokerRequest
				if wire.Read(c, &req, brokerFrame) != nil {
					return
				}
				if mode == "dropped" {
					return
				}
				if mode == "stalled" {
					time.Sleep(200 * time.Millisecond)
					return
				}
				if mode == "malformed" {
					c.Write([]byte{0, 0, 0, 1, '{'})
					return
				}
				rev, _ := Revisions([]byte(fixture))
				result := Result{Save: Saved, Runtime: RuntimeNotAttempted, BaselineRevision: rev, CandidateRevision: rev, SavedRevision: rev}
				result.RequestID = req.RequestID
				r := brokerResponse{Version: brokerVersion, RequestID: req.RequestID, Result: result}
				if mode == "rejected" {
					r.Result = Result{RequestID: req.RequestID, Save: NotSaved, Runtime: RuntimeNotAttempted}
					r.Error = "mutation rejected"
				}
				if mode == "unknown" {
					r.Result.Save = CommitUnknown
					r.Result.SavedRevision = ""
					r.Error = "mutation rejected"
				}
				switch mode {
				case "wrong-version":
					r.Version++
				case "wrong-id":
					r.RequestID = "00000000000000000000000000000000"
				case "wrong-result-id":
					r.Result.RequestID = "00000000000000000000000000000000"
				case "mixed-read":
					r.Fallback = &FallbackView{Revision: "bad", Group: "alpha"}
				}
				wire.Write(c, r, brokerFrame)
				c.CloseWrite()
			}()
			uid := uint32(os.Geteuid())
			if mode == "wrong-peer" {
				uid++
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			rev, _ := Revisions([]byte(fixture))
			r, e := mutateViaBrokerAt(ctx, path, rev, Delete{Name: "alpha"}, uid)
			switch mode {
			case "saved":
				if e != nil || r.Save != Saved {
					t.Fatalf("%+v %v", r, e)
				}
			case "rejected":
				if !errors.Is(e, ErrBrokerRejected) || r.Save != NotSaved {
					t.Fatalf("%+v %v", r, e)
				}
			case "wrong-peer":
				if e != ErrBrokerPeer || r.Save != NotSaved {
					t.Fatalf("%+v %v", r, e)
				}
			default:
				if e != ErrCommitUnknown || r.Save != CommitUnknown {
					t.Fatalf("%+v %v", r, e)
				}
			}
			<-done
		})
	}
}

// Real root broker and exact unprivileged client; sequencing-only test
// validator. /tmp socket bypasses activation admission deliberately.
func TestBrokerCrossUIDClient(t *testing.T) {
	if mode := os.Getenv("FIVEGPN_BROKER_CLIENT"); mode != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		rev, _ := Revisions([]byte(fixture))
		r, e := mutateViaBrokerAt(ctx, os.Getenv("FIVEGPN_TEST_SOCKET"), rev, Update{Name: "alpha", Node: []byte(replacement)}, 0)
		switch mode {
		case "saved":
			if e != nil || r.Save != Saved {
				os.Exit(81)
			}
		case "rejected":
			if e != ErrBrokerRejected || r.Save != NotSaved {
				os.Exit(82)
			}
		default:
			if e != ErrCommitUnknown || r.Save != CommitUnknown {
				os.Exit(83)
			}
		}
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("requires disposable root cross-UID test")
	}
	dir, e := os.MkdirTemp("", "5gpn-broker-peer-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	src, e := os.Open(exe)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	helper := filepath.Join(dir, "helper")
	dst, e := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(dst, src); e != nil {
		dst.Close()
		t.Fatal(e)
	}
	if e = dst.Close(); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"saved", "rejected", "unknown", "wrong-uid"} {
		t.Run(mode, func(t *testing.T) {
			backend, _ := diskBackend(t)
			if mode == "rejected" {
				backend.validator = workerFunc(func(context.Context, Binding, []byte, []byte) (Verdict, error) { return Verdict{}, ErrInvalidVerdict })
			}
			if mode == "unknown" {
				backend.failpoint = func(stage string) error {
					if stage == "renamed" {
						return errors.New("synthetic interruption")
					}
					return nil
				}
			}
			path := filepath.Join(dir, mode+".sock")
			ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			if e = os.Chmod(path, 0666); e != nil {
				t.Fatal(e)
			}
			peer := uint32(65534)
			if mode == "wrong-uid" {
				peer = 65533
			}
			broker := &Broker{listener: ln, backend: backend, peerUID: peer}
			cmd := exec.Command(helper, "-test.run=^TestBrokerCrossUIDClient$")
			cmd.Env = []string{"FIVEGPN_BROKER_CLIENT=" + mode, "FIVEGPN_TEST_SOCKET=" + path}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			r, e := broker.ServeOne(ctx)
			if mode == "saved" {
				if e != nil || r.Save != Saved {
					t.Fatalf("%+v %v", r, e)
				}
			} else if e == nil {
				t.Fatal("expected rejection or unknown")
			}
			if e = cmd.Wait(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestClientLostReplyAfterPublication(t *testing.T) {
	backend, dir := diskBackend(t)
	path := filepath.Join(dir, "lost.sock")
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	broker, _ := testBroker(ln, backend)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backend.failpoint = func(stage string) error {
		if stage == "published.readback" {
			cancel()
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() { r, e := broker.ServeOne(context.Background()); done <- outcome{r, e} }()
	rev, _ := Revisions([]byte(fixture))
	r, e := mutateViaBrokerAt(ctx, path, rev, Update{Name: "alpha", Node: []byte(replacement)}, uint32(os.Geteuid()))
	if e != ErrCommitUnknown || r.Save != CommitUnknown {
		t.Fatalf("lost reply claimed certainty: %+v %v", r, e)
	}
	server := <-done
	if server.result.Save != Saved {
		t.Fatalf("server lost durable result: %+v %v", server.result, server.err)
	}
	raw, e := backend.Read(context.Background())
	if e != nil || string(raw) == fixture {
		t.Fatalf("publication not observed: %v", e)
	}
	// Use only the original public revision and lost-reply result. The caller
	// has no protected whole-config bytes from which to hash a candidate.
	if r.CandidateRevision != "" {
		t.Fatal("test did not lose the candidate receipt")
	}
	for _, baseline := range []string{rev, rev[:32]} {
		done := make(chan error, 1)
		go func() { _, e := broker.ServeOne(context.Background()); done <- e }()
		observation, e := reconcileAt(context.Background(), path, uint32(os.Geteuid()), baseline, r.CandidateRevision)
		if e != nil || observation.BaselineMatch || observation.CandidateKnown || observation.CandidateMatch || !fullRevision(observation.Revision) {
			t.Fatalf("lost-reply observation: %+v %v", observation, e)
		}
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
}
