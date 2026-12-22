//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"golang.org/x/time/rate"
)

func protocolBroker(t *testing.T) (*Broker, string) {
	t.Helper()
	backend, dir := diskBackend(t)
	path := filepath.Join(dir, "protocol.sock")
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	b, _ := testBroker(ln, backend)
	return b, path
}
func protocolCall(t *testing.T, b *Broker, path string, req brokerRequest) (brokerResponse, error, error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, e := b.ServeOne(context.Background()); done <- e }()
	conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	e = wire.Write(conn, req, brokerFrame)
	if e == nil {
		e = conn.CloseWrite()
	}
	var r brokerResponse
	if e == nil {
		e = wire.Read(conn, &r, brokerResponseFrame)
	}
	return r, e, <-done
}
func request(op operationWire) brokerRequest {
	id, _ := newRequestID()
	return brokerRequest{Version: brokerVersion, RequestID: id, Operation: op}
}

func TestBrokerVersionIDAndBudgets(t *testing.T) {
	b, path := protocolBroker(t)
	for _, req := range []brokerRequest{
		{Version: 0, RequestID: strings.Repeat("a", 32), Operation: operationWire{Kind: "nodes.list"}},
		{Version: 2, RequestID: strings.Repeat("b", 32), Operation: operationWire{Kind: "nodes.list"}},
		{Version: 1, RequestID: "bad", Operation: operationWire{Kind: "nodes.list"}},
		{Version: 1, RequestID: strings.Repeat("A", 32), Operation: operationWire{Kind: "nodes.list"}},
	} {
		if _, e, se := protocolCall(t, b, path, req); e == nil || se == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	req := request(operationWire{Kind: "nodes.list"})
	r, e, se := protocolCall(t, b, path, req)
	if e != nil || se != nil || r.Version != 1 || r.RequestID != req.RequestID || r.Result.RequestID != req.RequestID {
		t.Fatalf("bad receipt %+v %v %v", r, e, se)
	}
	if _, e, se = protocolCall(t, b, path, req); e == nil || se == nil {
		t.Fatal("duplicate accepted")
	}
	if b.limiter.Burst() != 10 || b.limiter.Limit() != 0.5 {
		t.Fatal("incorrect default limiter")
	}
	b.limiter = rate.NewLimiter(0, 1)
	if _, e, se = protocolCall(t, b, path, request(operationWire{Kind: "fallback.get"})); e != nil || se != nil {
		t.Fatal(e, se)
	}
	if _, e, se = protocolCall(t, b, path, request(operationWire{Kind: "fallback.get"})); e == nil || se == nil {
		t.Fatal("rate budget bypass")
	}
	if limit := rate.NewLimiter(rate.Every(2*time.Second), 10); limit.Burst() != 10 || limit.Limit() != 0.5 {
		t.Fatal("incorrect budget")
	}
}

func TestBrokerReadProjectionAndReconcile(t *testing.T) {
	b, path := protocolBroker(t)
	uid := uint32(os.Geteuid())
	serve := func(fn func()) {
		done := make(chan error, 1)
		go func() { _, e := b.ServeOne(context.Background()); done <- e }()
		fn()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	want, e := ProjectNodes([]byte(fixture))
	if e != nil {
		t.Fatal(e)
	}
	serve(func() {
		got, e := listNodesAt(context.Background(), path, uid)
		if e != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("view changed: %+v %v", got, e)
		}
		raw, _ := json.Marshal(got)
		if strings.Contains(string(raw), "synthetic-controller-secret") || strings.Contains(string(raw), "do-not-open-provider") {
			t.Fatal("protected data leaked")
		}
		if !strings.Contains(got.Nodes[0].Config, "synthetic-inline-password") || !strings.Contains(got.Nodes[0].Config, "future-field") {
			t.Fatal("authorized full node lost")
		}
	})
	fallback, e, se := protocolCall(t, b, path, request(operationWire{Kind: "fallback.get"}))
	expected, _ := ProjectFallback([]byte(fixture))
	if e != nil || se != nil || fallback.Fallback == nil || *fallback.Fallback != expected {
		t.Fatal(e, se, fallback)
	}
	baseline, _ := Revisions([]byte(fixture))
	candidate := prepare(t, Update{Name: "alpha", Node: []byte(replacement)}).Binding().Candidate
	serve(func() {
		v, e := reconcileAt(context.Background(), path, uid, baseline, candidate)
		if e != nil || !v.BaselineMatch || v.CandidateMatch {
			t.Fatalf("%+v %v", v, e)
		}
	})
	b.backend.failpoint = func(stage string) error {
		if stage == "renamed" {
			return errors.New("synthetic post-publication loss")
		}
		return nil
	}
	// A disk candidate match is just an observation; no Save/Runtime in response.
	r, e := diskMutate(b.backend)
	if e == nil || r.Save != CommitUnknown {
		t.Fatalf("%+v %v", r, e)
	}
	serve(func() {
		v, e := reconcileAt(context.Background(), path, uid, baseline, candidate)
		if e != nil || v.BaselineMatch || !v.CandidateMatch {
			t.Fatalf("%+v %v", v, e)
		}
	})
	// Backend.Read must reject tampered metadata, not project an unverified file.
	os.Chmod(filepath.Join(filepath.Dir(path), configName), 0666)
	rejected, e, se := protocolCall(t, b, path, request(operationWire{Kind: "nodes.list"}))
	if e != nil || se == nil || rejected.Error == "" || rejected.Nodes != nil || strings.Contains(rejected.Error, filepath.Dir(path)) {
		t.Fatalf("%+v %v %v", rejected, e, se)
	}
}

func TestBrokerReadClosedUnion(t *testing.T) {
	b, path := protocolBroker(t)
	for _, op := range []operationWire{
		{Kind: "nodes.list", Name: "alpha"}, {Kind: "fallback.get", Nodes: []byte("x")},
		{Kind: "nodes.list", Baseline: strings.Repeat("a", 64)},
		{Kind: "revision.reconcile", Baseline: "bad", Candidate: strings.Repeat("a", 64)},
		{Kind: "nodes.delete", Name: "alpha", Candidate: strings.Repeat("a", 64)},
	} {
		r, e, se := protocolCall(t, b, path, request(op))
		if e != nil || se == nil || r.Error == "" || r.Nodes != nil || r.Reconciliation != nil {
			t.Fatalf("bad union %+v %v %v", r, e, se)
		}
	}
}

func TestBrokerActualBase64PayloadBoundary(t *testing.T) {
	for _, kind := range []string{"nodes.import", "nodes.update"} {
		for _, size := range []int{MaxNodeBytes, MaxNodeBytes + 1} {
			t.Run(fmt.Sprintf("%s/%d", kind, size), func(t *testing.T) {
				b, path := protocolBroker(t)
				text := "name: alpha\ntype: ss\npassword: synthetic\n"
				if kind == "nodes.import" {
					text = "proxies: [{name: gamma, type: http}]\n"
				}
				// YAML comments pad exact byte size while preserving valid inert syntax.
				payload := []byte(text + "#" + strings.Repeat("x", size-len(text)-2) + "\n")
				op := operationWire{Kind: kind}
				if kind == "nodes.import" {
					op.Nodes = payload
				} else {
					op.Name = "alpha"
					op.Node = payload
				}
				req := request(op)
				req.Revision, _ = Revisions([]byte(fixture))
				raw, e := json.Marshal(req)
				if e != nil || len(raw) <= size || len(raw) > brokerCheckFrame {
					t.Fatal("not real base64 boundary", len(raw), e)
				}
				r, e, se := protocolCall(t, b, path, req)
				if e != nil {
					t.Fatal(e)
				}
				if size == MaxNodeBytes {
					if se != nil || r.Result.Save != Saved {
						t.Fatal(r, se)
					}
				} else if se == nil || r.Result.Save != NotSaved {
					t.Fatal("oversized payload accepted", r, se)
				}
			})
		}
	}
}

func TestBrokerReadScalarRoundTripAndStreaming(t *testing.T) {
	for _, v := range []any{nil, "opaque", int64(-4), uint64(1 << 63), true, 1.5, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)} {
		w, e := scalarToWire(v)
		if e != nil {
			t.Fatal(e)
		}
		got, e := w.value()
		if e != nil || !reflect.DeepEqual(got, v) {
			t.Fatalf("%#v %#v %v", v, got, e)
		}
	}
	// 16 near-MiB nodes make a projected view > request cap without truncation.
	// Escaping-heavy content exercises actual per-node JSON expansion (~96MiB).
	nodes := &nodesWire{Revision: strings.Repeat("a", 64), Group: "Proxies", Nodes: []nodeWire{}}
	for i := 0; i < 16; i++ {
		nodes.Nodes = append(nodes.Nodes, nodeWire{Name: fmt.Sprint(i), Type: "http", Server: scalarWire{Kind: "none"}, Port: scalarWire{Kind: "none"}, Config: strings.Repeat("\x00", (1<<20)-128)})
	}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		defer writer.Close()
		done <- writeBrokerResponse(writer, brokerResponse{Version: 1, RequestID: strings.Repeat("a", 32), Nodes: nodes})
	}()
	var header [4]byte
	if _, e := io.ReadFull(reader, header[:]); e != nil {
		t.Fatal(e)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size <= brokerFrame || size > brokerResponseFrame {
		t.Fatal("incorrect heavy view bound", size)
	}
	n, e := io.Copy(io.Discard, reader)
	reader.Close()
	if e != nil || n != int64(size) {
		t.Fatal(n, size, e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	small, _ := packNodes(NodesView{Revision: strings.Repeat("a", 64), Group: "Proxies", Nodes: []NodeView{{Name: "a", Config: "opaque\nsecret"}}})
	if e := writeBrokerResponse(&buf, brokerResponse{Nodes: small}); e != nil {
		t.Fatal(e)
	}
	var r brokerResponse
	if e := wire.Read(&buf, &r, brokerResponseFrame); e != nil || !reflect.DeepEqual(r.Nodes, small) {
		t.Fatal("streamed closed JSON mismatch", e)
	}
	t.Logf("measured streamed response: %d bytes for 16MiB escaping-heavy node view", size)
}

func TestBrokerServeCancellation(t *testing.T) {
	b, path := protocolBroker(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	// All accepted connections stall before framing. Cancellation must join the
	// worker, close queued sockets and unblock accept, without leaking goroutines.
	var conns []*net.UnixConn
	for i := 0; i < 7; i++ {
		c, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		conns = append(conns, c)
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not join")
	}
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		var x [1]byte
		c.Read(x[:])
		c.Close()
	}
}

func TestBrokerServeQueueBound(t *testing.T) {
	b, path := protocolBroker(t)
	entered, release := make(chan struct{}), make(chan struct{})
	b.backend.validator = workerFunc(func(_ context.Context, b Binding, _, _ []byte) (Verdict, error) {
		close(entered)
		<-release
		return Verdict{b, true}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	dial := func() *net.UnixConn {
		c, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	first := dial()
	req := request(operationWire{Kind: "nodes.update", Name: "alpha", Node: []byte(replacement)})
	req.Revision, _ = Revisions([]byte(fixture))
	if e := wire.Write(first, req, brokerFrame); e != nil {
		t.Fatal(e)
	}
	first.CloseWrite()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("mutation not executing")
	}
	var queued []*net.UnixConn
	for i := 0; i < 4; i++ {
		c := dial()
		if e := wire.Write(c, request(operationWire{Kind: "nodes.list"}), brokerFrame); e != nil {
			t.Fatal(e)
		}
		c.CloseWrite()
		queued = append(queued, c)
	}
	excess := dial()
	excess.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, e := excess.Read(one[:]); e == nil {
		t.Fatal("queue overflow returned data")
	} else if e, ok := e.(net.Error); ok && e.Timeout() {
		t.Fatal("excess accepted socket was not closed")
	}
	close(release)
	var receipt brokerResponse
	if e := wire.Read(first, &receipt, brokerResponseFrame); e != nil || receipt.Result.Save != Saved {
		t.Fatal(e, receipt)
	}
	for _, c := range queued {
		var r brokerResponse
		if e := wire.Read(c, &r, brokerResponseFrame); e != nil || r.Nodes == nil {
			t.Fatal("bounded queued read lost", e)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop")
	}
}

func BenchmarkBrokerHeavyResponse(b *testing.B) {
	nodes := &nodesWire{Revision: strings.Repeat("a", 64), Group: "Proxies"}
	for i := 0; i < 16; i++ {
		nodes.Nodes = append(nodes.Nodes, nodeWire{Name: fmt.Sprint(i), Config: strings.Repeat("\x00", (1<<20)-128)})
	}
	r := brokerResponse{Nodes: nodes}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := writeBrokerResponse(io.Discard, r); e != nil {
			b.Fatal(e)
		}
	}
}
