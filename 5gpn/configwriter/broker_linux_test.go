//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

func TestBrokerClosedMutationAndPeerCredentials(t *testing.T) {
	backend, dir := diskBackend(t)
	socket := filepath.Join(dir, "broker.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	broker, err := testBroker(listener, backend)
	if err != nil {
		t.Fatal(err)
	}

	server := make(chan error, 1)
	go func() {
		_, err := broker.ServeOne(context.Background())
		server <- err
	}()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	revision, _ := Revisions([]byte(fixture))
	req := brokerRequest{Version: brokerVersion, RequestID: "0123456789abcdef0123456789abcdef",
		Revision:  revision,
		Operation: operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)},
	}
	if err := wire.Write(conn, req, brokerFrame); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response brokerResponse
	if err := wire.Read(conn, &response, brokerFrame); err != nil {
		t.Fatal(err)
	}
	if response.Error != "" || response.Result.Save != Saved {
		t.Fatalf("broker response: %+v", response)
	}
	if err := <-server; err != nil {
		t.Fatal(err)
	}
	conn.Close()

	saved, err := backend.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) == fixture {
		t.Fatal("broker did not publish mutation")
	}
}

func TestBrokerRejectsWrongPeerAndUnknownOperation(t *testing.T) {
	backend, dir := diskBackend(t)
	socket := filepath.Join(dir, "broker.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	broker, err := testBroker(listener, backend)
	if err != nil {
		t.Fatal(err)
	}
	broker.peerUID = uint32(os.Geteuid() + 1)
	peerDone := make(chan error, 1)
	go func() { _, err := broker.ServeOne(context.Background()); peerDone <- err }()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-peerDone; err != ErrBrokerPeer {
		t.Fatalf("wrong peer result: %v", err)
	}
	conn.Close()

	listener2, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "broker2.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener2.Close()
	broker2, err := testBroker(listener2, backend)
	if err != nil {
		t.Fatal(err)
	}
	errDone := make(chan error, 1)
	go func() { _, err := broker2.ServeOne(context.Background()); errDone <- err }()
	conn2, err := net.DialUnix("unix", nil, listener2.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	req := brokerRequest{Version: brokerVersion, RequestID: "0123456789abcdef0123456789abcdef", Revision: "bad", Operation: operationWire{Kind: "arbitrary.path"}}
	if err := wire.Write(conn2, req, brokerFrame); err != nil {
		t.Fatal(err)
	}
	if err := conn2.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-errDone; err == nil || err.Error() != "unsupported broker operation" {
		t.Fatalf("unknown operation result: %v", err)
	}
	conn2.Close()
}

func TestBrokerContextDeadline(t *testing.T) {
	backend, dir := diskBackend(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "broker.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	broker, err := testBroker(listener, backend)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := broker.ServeOne(ctx); err == nil {
		t.Fatal("deadline did not stop broker accept")
	}
}

func testBroker(l *net.UnixListener, b *Backend) (*Broker, error) {
	return &Broker{listener: l, backend: b, peerUID: uint32(os.Geteuid()), allowRoot: true}, nil
}

func testBrokerWithGate(t *testing.T, backend *Backend, path string, gate func() error) (*Broker, func()) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	backend.admission = gate // private in-package test seam; immutable after startup in production.
	b, err := testBroker(ln, backend)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	return b, func() { _ = b.Close(); _ = os.Remove(path) }
}

func shortAdmissionSocket(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "ga-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name+".sock")
}

func TestBrokerOperationUnion(t *testing.T) {
	for _, w := range []operationWire{
		{Kind: "nodes.delete", Name: "alpha", Group: "beta"},
		{Kind: "nodes.import", Nodes: []byte("x"), Node: []byte("y")},
		{Kind: "nodes.update", Name: "alpha"},
		{Kind: "fallback.set", Group: "alpha", Name: "beta"},
	} {
		if _, err := decodeOperation(w); err == nil {
			t.Fatalf("accepted mixed fields: %+v", w)
		}
	}
}

func TestBrokerAccountAdmissionBeforeReadDecodeAndReply(t *testing.T) {
	for _, phase := range []string{"pre-request", "post-read"} {
		t.Run(phase, func(t *testing.T) {
			backend, _ := diskBackend(t)
			var calls atomic.Int32
			gate := func() error {
				n := calls.Add(1)
				if phase == "pre-request" && n >= 1 {
					return ErrAdmissionUnavailable
				}
				if phase == "post-read" && n >= 5 {
					return ErrAdmissionUnavailable
				}
				return nil
			}
			socket := shortAdmissionSocket(t, "read")
			b, closeBroker := testBrokerWithGate(t, backend, socket, gate)
			defer closeBroker()
			// For the pre-request case send malformed bytes: the guard must reject
			// before the JSON decoder can return its own framing error.
			done := make(chan error, 1)
			go func() { _, e := b.ServeOne(context.Background()); done <- e }()
			conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
			if e != nil {
				t.Fatal(e)
			}
			if phase == "pre-request" {
				_, _ = conn.Write([]byte{0, 0, 0, 1, 'x'})
			} else {
				_ = wire.Write(conn, request(operationWire{Kind: "nodes.list"}), brokerFrame)
				_ = conn.CloseWrite()
				var response brokerResponse
				if e = wire.Read(conn, &response, brokerFrame); e != nil {
					t.Fatalf("read gated response: %v", e)
				}
				if response.Nodes != nil || response.Error != "request rejected" {
					t.Fatalf("read response escaped failed final admission: %+v", response)
				}
			}
			select {
			case e = <-done:
				if !errors.Is(e, ErrAdmissionUnavailable) {
					t.Fatalf("admission not enforced: %v", e)
				}
			case <-time.After(time.Second):
				t.Fatal("broker did not finish")
			}
			conn.Close()
		})
	}
}

func TestBrokerSuppressesReadAndPreviewWhenAdmissionChangesAfterDispatch(t *testing.T) {
	for _, kind := range []string{"nodes.list", "fallback.get", "revision.reconcile", "nodes.preview"} {
		t.Run(kind, func(t *testing.T) {
			backend, _ := diskBackend(t)
			var calls atomic.Int32
			threshold := int32(5) // initial broker check, three read checks, final broker check
			if kind == "nodes.preview" {
				threshold = 6 // preview's four backend checks plus both broker checks
			}
			gate := func() error {
				if calls.Add(1) >= threshold {
					return ErrAdmissionUnavailable
				}
				return nil
			}
			socket := shortAdmissionSocket(t, "late")
			b, closeBroker := testBrokerWithGate(t, backend, socket, gate)
			defer closeBroker()
			revision, _ := Revisions([]byte(fixture))
			op := operationWire{Kind: kind}
			req := request(op)
			if kind == "nodes.preview" {
				req.Revision = revision
				req.Operation.Nodes = []byte("proxies:\n  - {name: gamma, type: http, server: example.invalid, port: 80}\n")
			}
			if kind == "revision.reconcile" {
				req.Operation.Baseline = strings.Repeat("0", 64)
			}
			response, readErr, serverErr := protocolCall(t, b, socket, req)
			if readErr != nil || !errors.Is(serverErr, ErrAdmissionUnavailable) {
				t.Fatalf("unexpected transport/admission result: %v %v", readErr, serverErr)
			}
			if response.Error != "request rejected" || response.Nodes != nil || response.Fallback != nil || response.Reconciliation != nil || response.Preview != nil {
				t.Fatalf("read authority escaped failed final check: %+v", response)
			}
		})
	}
}

func TestOnlyDurableMutationReceiptsSurviveAdmissionFailure(t *testing.T) {
	for _, state := range []SaveState{NotSaved, Saved, CommitUnknown} {
		req := request(operationWire{Kind: "nodes.update"})
		resp := brokerResponse{Result: Result{Save: state}}
		if got := preservesDurableMutationReceipt(req, resp); got != (state == Saved || state == CommitUnknown) {
			t.Fatalf("mutation state %q preserve=%v", state, got)
		}
	}
	for _, kind := range []string{"nodes.list", "fallback.get", "revision.reconcile", "nodes.preview"} {
		if preservesDurableMutationReceipt(request(operationWire{Kind: kind}), brokerResponse{Result: Result{Save: Saved}}) {
			t.Fatalf("nonmutation %q retained durable result", kind)
		}
	}
}

func TestBrokerAccountAdmissionRejectsMutationAfterValidationAndBeforeRename(t *testing.T) {
	for _, phase := range []string{"after-validation", "before-rename"} {
		t.Run(phase, func(t *testing.T) {
			backend, _ := diskBackend(t)
			var calls atomic.Int32
			var changedBeforeRename atomic.Bool
			if phase == "before-rename" {
				backend.failpoint = func(stage string) error {
					if stage == "before_rename" {
						changedBeforeRename.Store(true)
					}
					return nil
				}
			}
			gate := func() error {
				n := calls.Add(1)
				if phase == "after-validation" && n >= 3 {
					return ErrAdmissionUnavailable
				}
				if phase == "before-rename" && changedBeforeRename.Load() {
					return ErrAdmissionUnavailable
				}
				return nil
			}
			socket := shortAdmissionSocket(t, "mutation")
			b, closeBroker := testBrokerWithGate(t, backend, socket, gate)
			defer closeBroker()
			rev, _ := Revisions([]byte(fixture))
			req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
			req.Revision = rev
			// Hook the validator boundary to simulate the observed local account
			// identity changing while independent validation is in progress.
			backend.validator = workerFunc(func(_ context.Context, binding Binding, old, next []byte) (Verdict, error) {
				if phase == "after-validation" {
					calls.Store(2)
				}
				return Verdict{Binding: binding, Approved: true}, nil
			})
			result, _, serverErr := protocolCall(t, b, socket, req)
			if serverErr == nil || !errors.Is(serverErr, ErrAdmissionUnavailable) || result.Result.Save != NotSaved {
				t.Fatalf("admission failure state %+v %v", result, serverErr)
			}
			raw, e := os.ReadFile(filepath.Join(backend.directory, configName))
			if e != nil || !bytes.Equal(raw, []byte(fixture)) {
				t.Fatalf("changed file on denied admission: %v", e)
			}
		})
	}
}

func TestBrokerAccountAdmissionRejectsPreviewBeforeReceipt(t *testing.T) {
	backend, _ := diskBackend(t)
	var calls atomic.Int32
	gate := func() error {
		if calls.Add(1) >= 3 {
			return ErrAdmissionUnavailable
		}
		return nil
	}
	socket := shortAdmissionSocket(t, "preview")
	b, closeBroker := testBrokerWithGate(t, backend, socket, gate)
	defer closeBroker()
	rev, _ := Revisions([]byte(fixture))
	req := request(operationWire{Kind: "nodes.preview", Nodes: []byte("proxies:\n  - {name: gamma, type: http, server: example.invalid, port: 80}\n")})
	req.Revision = rev
	response, _, serverErr := protocolCall(t, b, socket, req)
	if !errors.Is(serverErr, ErrAdmissionUnavailable) || response.Preview != nil || response.Nodes != nil || response.Result.Save != NotSaved {
		t.Fatalf("preview escaped failed account check: %+v %v", response, serverErr)
	}
	raw, e := os.ReadFile(filepath.Join(backend.directory, configName))
	if e != nil || !bytes.Equal(raw, []byte(fixture)) {
		t.Fatalf("preview changed file: %v", e)
	}
}

func TestNewBrokerRequiresStartupAdmission(t *testing.T) {
	backend, _ := diskBackend(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: shortAdmissionSocket(t, "missing-gate"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err = NewBroker(ln, backend, 1001, 1001); !errors.Is(err, ErrAdmissionUnavailable) {
		t.Fatalf("missing startup callback accepted: %v", err)
	}
}

func TestBrokerAccountAdmissionDoesNotRewriteSavedOrUnknownReceipt(t *testing.T) {
	for _, state := range []string{"saved", "commit-unknown"} {
		t.Run(state, func(t *testing.T) {
			backend, _ := diskBackend(t)
			var calls atomic.Int32
			gate := func() error {
				if calls.Add(1) >= 5 {
					return ErrAdmissionUnavailable
				}
				return nil
			}
			if state == "commit-unknown" {
				backend.failpoint = func(stage string) error {
					if stage == "renamed" {
						return errors.New("simulated post-rename interruption")
					}
					return nil
				}
			}
			socket := shortAdmissionSocket(t, "receipt")
			b, closeBroker := testBrokerWithGate(t, backend, socket, gate)
			defer closeBroker()
			rev, _ := Revisions([]byte(fixture))
			req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
			req.Revision = rev
			response, _, serverErr := protocolCall(t, b, socket, req)
			want := Saved
			if state == "commit-unknown" {
				want = CommitUnknown
			}
			if response.Result.Save != want {
				t.Fatalf("admission rewrote publication state to %q, want %q (%v)", response.Result.Save, want, serverErr)
			}
		})
	}
}

func TestConfigCheckResponseNeverPreservesMutationReceipts(t *testing.T) {
	req := request(operationWire{Kind: "config.validate"})
	for _, state := range []SaveState{NotSaved, Saved, CommitUnknown} {
		if preservesDurableMutationReceipt(req, brokerResponse{Result: Result{Save: state}}) {
			t.Fatalf("config check retained mutation state %q", state)
		}
	}
}

func TestBrokerCancellationAndSerialization(t *testing.T) {
	backend, dir := diskBackend(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "cancel.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b, _ := testBroker(ln, backend)
	b.mu.Lock()
	if _, err = b.ServeOne(context.Background()); err == nil {
		t.Fatal("concurrent use accepted")
	}
	b.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := b.ServeOne(ctx); done <- e }()
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancel accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt accept")
	}
}
