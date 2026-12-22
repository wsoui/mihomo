//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

// Tests use only inert workerFunc sequencing doubles and disposable files.
// They do not call runtime adapter/config/provider/TLS/credential constructors.
type auditCapture struct{ lines chan []byte }

func (c *auditCapture) Write(p []byte) (int, error) {
	c.lines <- append([]byte(nil), p...)
	return len(p), nil
}
func auditedProtocolBroker(t *testing.T) (*Broker, string, *auditCapture, *BrokerAudit) {
	t.Helper()
	b, path := protocolBroker(t)
	capture := &auditCapture{lines: make(chan []byte, 128)}
	a := NewBrokerAudit(capture)
	t.Cleanup(a.Close)
	if err := b.SetAudit(a); err != nil {
		t.Fatal(err)
	}
	return b, path, capture, a
}
func auditLine(t *testing.T, c *auditCapture) (brokerAuditEvent, []byte) {
	t.Helper()
	select {
	case raw := <-c.lines:
		var event brokerAuditEvent
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&event); err != nil {
			t.Fatal(err)
		}
		if err := dec.Decode(new(any)); err != io.EOF {
			t.Fatal("not one JSON record")
		}
		validateAuditEvent(t, event)
		return event, raw
	case <-time.After(3 * time.Second):
		t.Fatal("missing audit record")
	}
	return brokerAuditEvent{}, nil
}
func member(s string, values ...string) bool {
	for _, value := range values {
		if value == s {
			return true
		}
	}
	return false
}
func validateAuditEvent(t *testing.T, e brokerAuditEvent) {
	t.Helper()
	if e.Version != 1 || e.Event != "broker_transaction" || e.Operation != auditOperation(e.Operation) ||
		!member(e.Result, "not_saved", "saved", "commit_unknown") ||
		!member(e.Outcome, "accepted", "rejected", "uncertain") ||
		!member(e.Failure, "none", "internal", "peer", "admission", "transport", "malformed", "envelope", "rate_limit", "request_id", "queue_full", "canceled", "conflict", "commit_unknown", "validation", "filesystem", "rejected") ||
		!member(e.Delivery, "not_attempted", "written", "failed") || e.ElapsedUS < 0 || e.ElapsedUS > brokerAuditMaxElapsedUS {
		t.Fatalf("invalid closed audit schema: %+v", e)
	}
	if e.RequestID != "" && !validRequestID(e.RequestID) {
		t.Fatal("invalid request id")
	}
	for _, hash := range []string{e.Baseline, e.Candidate, e.Saved} {
		if hash != "" && !fullRevision(hash) {
			t.Fatal("non-full audit hash")
		}
	}
}
func assertNoAuditSecrets(t *testing.T, raw []byte) {
	t.Helper()
	for _, secret := range []string{"AUDIT_SECRET_CANARY", "alpha", "example.invalid", "password", "proxies:", "/etc/", "https://", "TOKEN="} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("audit leaked %q", secret)
		}
	}
}

func TestBrokerAuditTransactionsAndRedaction(t *testing.T) {
	for _, mode := range []string{"saved", "reject", "unknown", "conflict", "read", "preview"} {
		t.Run(mode, func(t *testing.T) {
			b, path, capture, _ := auditedProtocolBroker(t)
			rev, _ := Revisions([]byte(fixture))
			req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement + "# AUDIT_SECRET_CANARY https://example.invalid TOKEN=secret\n")})
			req.Revision = rev
			switch mode {
			case "reject":
				b.backend.validator = workerFunc(func(context.Context, Binding, []byte, []byte) (Verdict, error) {
					return Verdict{}, errors.New("AUDIT_SECRET_CANARY /etc/private https://example.invalid TOKEN=secret")
				})
			case "unknown":
				b.backend.failpoint = func(stage string) error {
					if stage == "renamed" {
						return errors.New("AUDIT_SECRET_CANARY")
					}
					return nil
				}
			case "conflict":
				req.Revision = strings.Repeat("b", 64)
			case "read":
				req = request(operationWire{Kind: "nodes.list"})
			case "preview":
				req = request(operationWire{Kind: "nodes.preview", Nodes: []byte("proxies:\n  - {name: AUDIT_SECRET_CANARY, type: http, server: example.invalid, port: 80}\n")})
				req.Revision = rev
			}
			resp, readErr, serverErr := protocolCall(t, b, path, req)
			if readErr != nil {
				t.Fatal(readErr)
			}
			e, raw := auditLine(t, capture)
			assertNoAuditSecrets(t, raw)
			if e.PeerUID == nil || *e.PeerUID != uint32(os.Geteuid()) || e.RequestID != req.RequestID || e.Operation != req.Operation.Kind || e.Delivery != "written" {
				t.Fatalf("missing safe metadata: %+v", e)
			}
			switch mode {
			case "saved":
				if serverErr != nil || e.Result != "saved" || e.Failure != "none" || e.Baseline != rev || e.Candidate != resp.Result.CandidateRevision || e.Saved != resp.Result.SavedRevision {
					t.Fatalf("save event: %+v %v", e, serverErr)
				}
			case "unknown":
				if !errors.Is(serverErr, ErrCommitUnknown) || e.Result != "commit_unknown" || e.Outcome != "uncertain" || e.Failure != "commit_unknown" || e.Baseline != rev || !fullRevision(e.Candidate) || e.Saved != "" {
					t.Fatalf("unknown event: %+v %v", e, serverErr)
				}
			case "reject", "conflict":
				if serverErr == nil || e.Result != "not_saved" || e.Outcome != "rejected" || e.Saved != "" {
					t.Fatalf("reject event: %+v %v", e, serverErr)
				}
				if mode == "conflict" && e.Failure != "conflict" {
					t.Fatal("missing conflict category")
				}
			case "read", "preview":
				if serverErr != nil || e.Result != "not_saved" || e.Outcome != "accepted" {
					t.Fatalf("read/preview event: %+v %v", e, serverErr)
				}
			}
		})
	}
}

func TestBrokerAuditMalformedEnvelopePeerAndClosedOperation(t *testing.T) {
	for _, mode := range []string{"malformed", "envelope", "peer", "operation", "admission", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			b, path, capture, _ := auditedProtocolBroker(t)
			req := request(operationWire{Kind: "nodes.list"})
			switch mode {
			case "envelope":
				req.RequestID = "AUDIT_SECRET_CANARY"
			case "peer":
				b.peerUID++
			case "operation":
				req.Operation.Kind = "AUDIT_SECRET_CANARY https://example.invalid"
				req.Revision = "AUDIT_SECRET_CANARY"
			case "admission":
				b.backend.admission = func() error { return errors.New("AUDIT_SECRET_CANARY") }
			case "duplicate":
				b.seen = map[string]time.Time{req.RequestID: time.Now()}
			}
			if mode == "malformed" || mode == "peer" || mode == "admission" {
				done := make(chan error, 1)
				go func() { _, err := b.ServeOne(context.Background()); done <- err }()
				c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				_, _ = c.Write([]byte{0, 0, 0, 20, 'A'})
				_ = c.CloseWrite()
				select {
				case err = <-done:
					if err == nil {
						t.Fatal("invalid request accepted")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("request blocked")
				}
				c.Close()
			} else {
				_, _, err := protocolCall(t, b, path, req)
				if err == nil {
					t.Fatal("invalid request accepted")
				}
			}
			e, raw := auditLine(t, capture)
			assertNoAuditSecrets(t, raw)
			want := mode
			switch mode {
			case "operation":
				want = "rejected"
			case "duplicate":
				want = "request_id"
			}
			if e.Failure != want || e.Result != "not_saved" {
				t.Fatalf("unexpected failure: %+v", e)
			}
			if mode == "peer" && e.PeerUID != nil {
				t.Fatal("unauthenticated UID logged")
			}
			if mode == "operation" && (e.Operation != "unknown" || e.Baseline != "") {
				t.Fatal("arbitrary operation/revision logged")
			}
			if mode == "envelope" && e.RequestID != "" {
				t.Fatal("invalid ID logged")
			}
		})
	}
}

func TestBrokerAuditLostReplyPreservesDurableResult(t *testing.T) {
	b, path, capture, _ := auditedProtocolBroker(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	b.backend.validator = workerFunc(func(_ context.Context, binding Binding, _, _ []byte) (Verdict, error) {
		close(entered)
		<-release
		return Verdict{Binding: binding, Approved: true}, nil
	})
	done := make(chan struct {
		r   Result
		err error
	}, 1)
	go func() {
		r, err := b.ServeOne(context.Background())
		done <- struct {
			r   Result
			err error
		}{r, err}
	}()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := Revisions([]byte(fixture))
	req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
	req.Revision = rev
	if err = wire.Write(c, req, brokerFrame); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("validator not entered")
	}
	_ = c.Close() // client loses all response authority before the durable commit
	once.Do(func() { close(release) })
	select {
	case got := <-done:
		if got.r.Save != Saved || got.err == nil {
			t.Fatalf("lost reply rewrote durable result: %+v %v", got.r, got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("lost reply blocked")
	}
	e, _ := auditLine(t, capture)
	if e.Result != "saved" || e.Outcome != "accepted" || e.Delivery != "failed" || e.Failure != "none" || e.Saved == "" {
		t.Fatalf("lost reply obscured durable result: %+v", e)
	}
}

type stalledAuditWriter struct {
	entered chan struct{}
	release chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (w *stalledAuditWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	select {
	case <-w.done:
	default:
		close(w.done)
	}
	return len(p), nil
}
func TestBrokerAuditStalledSinkBoundedNonblockingAndReceipts(t *testing.T) {
	b, path := protocolBroker(t)
	w := &stalledAuditWriter{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
	a := NewBrokerAudit(w)
	defer a.Close()
	defer func() {
		close(w.release)
		select {
		case <-w.done:
		case <-time.After(time.Second):
			t.Error("test did not release stalled writer")
		}
	}()
	if err := b.SetAudit(a); err != nil {
		t.Fatal(err)
	}
	a.offer(newBrokerAuditEvent())
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("consumer not entered")
	}
	for i := 0; i < brokerAuditCapacity; i++ {
		a.offer(newBrokerAuditEvent())
	}
	if len(a.queue) != brokerAuditCapacity {
		t.Fatal("queue capacity changed")
	}
	start := time.Now()
	for i := 0; i < 10000; i++ {
		a.offer(newBrokerAuditEvent())
	}
	if time.Since(start) > time.Second || a.Dropped() != 10000 {
		t.Fatalf("overflow blocked or uncounted: %d", a.Dropped())
	}
	rev, _ := Revisions([]byte(fixture))
	req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
	req.Revision = rev
	resp, readErr, serverErr := protocolCall(t, b, path, req)
	if readErr != nil || serverErr != nil || resp.Result.Save != Saved || resp.Result.SavedRevision == "" {
		t.Fatalf("audit overflow changed receipt: %+v %v %v", resp.Result, readErr, serverErr)
	}
	if a.Dropped() != 10001 {
		t.Fatal("transaction loss not counted")
	}
	closed := make(chan struct{})
	go func() { a.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("shutdown waited for stalled logger")
	}
	if a.Dropped() != 10001+brokerAuditCapacity {
		t.Fatal("shutdown loss not counted")
	}
}

func TestBrokerAuditLossCounterSaturatesAndReported(t *testing.T) {
	capture := &auditCapture{lines: make(chan []byte, 2)}
	a := NewBrokerAudit(capture)
	defer a.Close()
	a.dropped.Store(^uint64(0) - 1)
	a.drop(10)
	if a.Dropped() != ^uint64(0) {
		t.Fatal("loss count wrapped")
	}
	a.offer(newBrokerAuditEvent())
	e, _ := auditLine(t, capture)
	if e.DroppedTotal != ^uint64(0) {
		t.Fatal("loss count not emitted")
	}
}

func TestBrokerAuditConcurrentOffersAndClose(t *testing.T) {
	a := NewBrokerAudit(io.Discard)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				a.offer(newBrokerAuditEvent())
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.Close() }()
	}
	wg.Wait()
	a.Close()
	if len(a.queue) != 0 {
		t.Fatal("closed audit retained queued telemetry")
	}
}

func TestBrokerServeEmitsAuditInsteadOfDroppingHandleResult(t *testing.T) {
	b, path, capture, _ := auditedProtocolBroker(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	for i := 0; i < 2; i++ {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		req := request(operationWire{Kind: "nodes.list"})
		req.RequestID = fmt.Sprintf("%032x", i+1)
		if err = wire.Write(c, req, brokerFrame); err != nil {
			t.Fatal(err)
		}
		_ = c.CloseWrite()
		var resp brokerResponse
		if err = wire.Read(c, &resp, brokerResponseFrame); err != nil {
			t.Fatal(err)
		}
		c.Close()
		e, _ := auditLine(t, capture)
		if e.RequestID != req.RequestID || e.Outcome != "accepted" {
			t.Fatalf("Serve result not audited: %+v", e)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
