//go:build linux

package configwriter

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

func TestBrokerRevisionConflictContract(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "node", true: "fallback"}[fallback], func(t *testing.T) {
			b, path := protocolBroker(t)
			full, short := Revisions([]byte(fixture))
			var op Operation = Delete{Name: "alpha"}
			want := full
			stale := strings.Repeat("0", 64)
			if fallback {
				op = SetFallback{Group: "alpha"}
				want = short
				stale = stale[:32]
			}
			done := make(chan error, 1)
			go func() { _, e := b.ServeOne(context.Background()); done <- e }()
			r, e := mutateViaBrokerAt(context.Background(), path, stale, op, uint32(os.Geteuid()))
			var conflict *RevisionConflictError
			if !errors.Is(e, ErrConflict) || !errors.As(e, &conflict) || conflict.Current != want || r.Save != NotSaved || r.SavedRevision != "" {
				t.Fatalf("result=%+v error=%v conflict=%+v", r, e, conflict)
			}
			if e := <-done; !errors.Is(e, ErrConflict) {
				t.Fatal(e)
			}
			raw, e := b.backend.Read(context.Background())
			if e != nil || string(raw) != fixture {
				t.Fatal("conflict changed file", e)
			}
		})
	}
}

func TestClientMalformedConflictIsUnknown(t *testing.T) {
	for _, mode := range []string{"bad-digest", "saved", "missing-digest", "wrong-error"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "conflict.sock")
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
				c.SetDeadline(time.Now().Add(2 * time.Second))
				var req brokerRequest
				if wire.Read(c, &req, brokerFrame) != nil {
					return
				}
				rev, _ := Revisions([]byte(fixture))
				r := brokerResponse{Version: brokerVersion, RequestID: req.RequestID, Result: Result{RequestID: req.RequestID, Save: NotSaved, Runtime: RuntimeNotAttempted}, Error: "revision conflict", ConflictRevision: rev}
				switch mode {
				case "bad-digest":
					r.ConflictRevision = "invalid"
				case "saved":
					r.Result.Save = Saved
					r.Result.BaselineRevision = rev
					r.Result.CandidateRevision = rev
					r.Result.SavedRevision = rev
					r.Error = ""
				case "missing-digest":
					r.ConflictRevision = ""
				case "wrong-error":
					r.Error = "mutation rejected"
				}
				wire.Write(c, r, brokerResponseFrame)
				c.CloseWrite()
			}()
			rev, _ := Revisions([]byte(fixture))
			r, e := mutateViaBrokerAt(context.Background(), path, rev, Delete{Name: "alpha"}, uint32(os.Geteuid()))
			if !errors.Is(e, ErrCommitUnknown) || r.Save != CommitUnknown {
				t.Fatalf("invalid conflict claimed certainty: %+v %v", r, e)
			}
			<-done
		})
	}
}
