//go:build linux

package configwriter

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrokerAuditLateAdmissionPreservesExactReceipt(t *testing.T) {
	for _, mode := range []string{"saved", "unknown", "read"} {
		t.Run(mode, func(t *testing.T) {
			b, path, capture, _ := auditedProtocolBroker(t)
			var changed atomic.Bool
			b.backend.admission = func() error {
				if changed.Load() {
					return ErrAdmissionUnavailable
				}
				return nil
			}
			b.backend.failpoint = func(stage string) error {
				if stage == "renamed" && mode == "unknown" {
					changed.Store(true)
					return errors.New("AUDIT_SECRET_CANARY")
				}
				if stage == "published.readback" && mode == "saved" {
					changed.Store(true)
				}
				return nil
			}
			rev, _ := Revisions([]byte(fixture))
			req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
			req.Revision = rev
			if mode == "read" {
				req = request(operationWire{Kind: "nodes.list"})
				var calls atomic.Int32
				b.backend.admission = func() error {
					if calls.Add(1) >= 5 {
						return ErrAdmissionUnavailable
					}
					return nil
				}
			}
			resp, readErr, serverErr := protocolCall(t, b, path, req)
			if readErr != nil {
				t.Fatal(readErr)
			}
			e, raw := auditLine(t, capture)
			assertNoAuditSecrets(t, raw)
			switch mode {
			case "saved":
				if !changed.Load() || serverErr != nil || resp.Result.Save != Saved || e.Result != "saved" || e.Saved != resp.Result.SavedRevision {
					t.Fatalf("saved receipt changed: %+v %+v %v", resp.Result, e, serverErr)
				}
			case "unknown":
				if resp.Result.Save != CommitUnknown || !errors.Is(serverErr, ErrCommitUnknown) || e.Result != "commit_unknown" {
					t.Fatalf("unknown receipt changed: %+v %+v %v", resp.Result, e, serverErr)
				}
			case "read":
				if resp.Nodes != nil || !errors.Is(serverErr, ErrAdmissionUnavailable) || e.Failure != "admission" || e.Outcome != "rejected" {
					t.Fatalf("read not suppressed: %+v %+v %v", resp, e, serverErr)
				}
			}
		})
	}
}

func TestBrokerServeAuditPeerFailure(t *testing.T) {
	b, path, capture, _ := auditedProtocolBroker(t)
	b.peerUID++
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, _ := auditLine(t, capture)
	if e.Failure != "peer" || e.PeerUID != nil || e.Operation != "unknown" {
		t.Fatalf("Serve peer audit: %+v", e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

type auditErrorWriter struct{ calls atomic.Int32 }

func (w *auditErrorWriter) Write([]byte) (int, error) {
	w.calls.Add(1)
	return 0, errors.New("AUDIT_SECRET_CANARY")
}
func TestBrokerAuditWriterFailureIsCountedWithoutRetry(t *testing.T) {
	w := new(auditErrorWriter)
	a := NewBrokerAudit(w)
	defer a.Close()
	a.offer(newBrokerAuditEvent())
	deadline := time.Now().Add(time.Second)
	for a.Dropped() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a.Dropped() != 1 || w.calls.Load() != 1 {
		t.Fatalf("writer failure retry/loss mismatch: %d %d", a.Dropped(), w.calls.Load())
	}
}

func TestBrokerAuditStartupBindingAndNumericBounds(t *testing.T) {
	b, _, capture, a := auditedProtocolBroker(t)
	if b.SetAudit(a) == nil {
		t.Fatal("replaced bound audit")
	}
	b.mu.Lock()
	if b.SetAudit(a) == nil {
		t.Fatal("changed audit while serving")
	}
	b.mu.Unlock()
	b.emitAudit(newBrokerAuditEvent(), time.Now().Add(-24*time.Hour))
	e, _ := auditLine(t, capture)
	if e.ElapsedUS != brokerAuditMaxElapsedUS {
		t.Fatal("elapsed overflow not clamped")
	}
	b.emitAudit(newBrokerAuditEvent(), time.Now().Add(24*time.Hour))
	e, _ = auditLine(t, capture)
	if e.ElapsedUS != 0 {
		t.Fatal("negative elapsed not clamped")
	}
	// Startup binding does not create a logger on the request path.
	var nilBroker *Broker
	if nilBroker.SetAudit(a) == nil || b.SetAudit(nil) == nil {
		t.Fatal("invalid binding accepted")
	}
	var nilAudit *BrokerAudit
	nilAudit.Close()
	if nilAudit.Dropped() != 0 {
		t.Fatal("nil audit count")
	}
}
