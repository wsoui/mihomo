//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
)

// BrokerSocket is fixed by deployment, never an RPC field.
const BrokerSocket = "/run/5gpn/config-writer.sock"
const brokerFrame = 8 << 20
const brokerCheckFrame = MaxCheckRequestFrame
const brokerResponseFrame = 128 << 20
const brokerVersion = 1

var ErrBrokerPeer = errors.New("untrusted broker peer")

type brokerRequest struct {
	Version   int           `json:"version"`
	RequestID string        `json:"request_id"`
	Revision  string        `json:"revision"`
	Operation operationWire `json:"operation"`
}
type operationWire struct {
	Kind       string `json:"kind"`
	Name       string `json:"name,omitempty"`
	Nodes      []byte `json:"nodes,omitempty"`
	Node       []byte `json:"node,omitempty"`
	Group      string `json:"group,omitempty"`
	Baseline   string `json:"baseline,omitempty"`
	Candidate  string `json:"candidate,omitempty"`
	Payload    []byte `json:"payload,omitempty"`
	CoreSHA256 string `json:"core_sha256,omitempty"`
}
type brokerResponse struct {
	Version          int             `json:"version"`
	RequestID        string          `json:"request_id"`
	Nodes            *nodesWire      `json:"nodes,omitempty"`
	Preview          *previewWire    `json:"preview,omitempty"`
	Fallback         *FallbackView   `json:"fallback,omitempty"`
	Reconciliation   *Reconciliation `json:"reconciliation,omitempty"`
	Result           Result          `json:"result"`
	Error            string          `json:"error,omitempty"`
	ConflictRevision string          `json:"conflict_revision,omitempty"`
	ConfigCheck      *ConfigCheck    `json:"config_check,omitempty"`
}

// Broker is a startup-bound capability with one serialized backend. The
// private root seam exists only for disposable in-package tests.
type Broker struct {
	listener  *net.UnixListener
	backend   *Backend
	peerUID   uint32
	mu        sync.Mutex
	allowRoot bool
	endpoint  string
	groupID   uint32
	limiter   *rate.Limiter
	seen      map[string]time.Time
	audit     *BrokerAudit // bound at startup, independent of transaction authority
}

func NewBroker(listener *net.UnixListener, backend *Backend, peerUID, groupID uint32) (*Broker, error) {
	if backend == nil || peerUID == 0 || groupID == 0 {
		return nil, ErrBrokerPeer
	}
	if backend.admission == nil {
		return nil, ErrAdmissionUnavailable
	}
	if err := admitListener(listener, BrokerSocket, groupID); err != nil {
		return nil, err
	}
	return &Broker{listener: listener, backend: backend, peerUID: peerUID, endpoint: BrokerSocket, groupID: groupID}, nil
}
func (b *Broker) admission() error {
	if b == nil || b.listener == nil || b.backend == nil || (b.peerUID == 0 && !b.allowRoot) {
		return ErrBrokerPeer
	}
	if b.endpoint != "" {
		return admitListener(b.listener, b.endpoint, b.groupID)
	}
	return nil
}
func (b *Broker) ServeOne(ctx context.Context) (Result, error) {
	if err := b.admission(); err != nil {
		return Result{}, err
	}
	if !b.mu.TryLock() {
		return Result{}, errors.New("broker busy")
	}
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	end := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	if err := b.listener.SetDeadline(end); err != nil {
		return Result{}, err
	}
	stop := brokerAfterCancel(ctx, func() { b.listener.SetDeadline(time.Now()) })
	defer stop()
	c, err := b.listener.AcceptUnix()
	if err != nil {
		return Result{}, err
	}
	return b.handle(ctx, c, time.Now().Add(10*time.Second))
}

// Serve executes one request and queues at most four accepted sockets. Queue
// overflow closes the connection; it never fabricates a definite save result.
func (b *Broker) Serve(ctx context.Context) error {
	if err := b.admission(); err != nil {
		return err
	}
	if !b.mu.TryLock() {
		return errors.New("broker busy")
	}
	defer b.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.listener.SetDeadline(time.Time{}); err != nil {
		return err
	}
	stop := brokerAfterCancel(ctx, func() { b.listener.SetDeadline(time.Now()) })
	defer stop()
	type queuedConn struct {
		conn *net.UnixConn
		end  time.Time
	}
	queue := make(chan queuedConn, 4)
	done := make(chan error, 1)
	go func() {
		defer close(queue)
		for {
			c, err := b.listener.AcceptUnix()
			if err != nil {
				done <- err
				return
			}
			started := time.Now()
			if requirePeerUID(c, b.peerUID) != nil {
				event := newBrokerAuditEvent()
				event.Failure = "peer"
				b.emitAudit(event, started)
				c.Close()
				continue
			}
			select {
			case queue <- queuedConn{c, time.Now().Add(10 * time.Second)}:
			default:
				event := newBrokerAuditEvent()
				uid := b.peerUID // authenticated SO_PEERCRED match above
				event.PeerUID, event.Failure = &uid, "queue_full"
				b.emitAudit(event, started)
				c.Close()
			}
		}
	}()
	for item := range queue {
		if ctx.Err() != nil {
			event := newBrokerAuditEvent()
			uid := b.peerUID
			event.PeerUID, event.Failure = &uid, "canceled"
			b.emitAudit(event, time.Now())
			item.conn.Close()
			continue
		}
		b.handle(ctx, item.conn, item.end)
	}
	err := <-done
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// handle runs only while mu is held; limiter and duplicate accounting share it.
func (b *Broker) handle(parent context.Context, conn *net.UnixConn, expires time.Time) (Result, error) {
	started := time.Now()
	event := newBrokerAuditEvent()
	defer func() { b.emitAudit(event, started) }()
	defer conn.Close()
	ctx, cancel := context.WithDeadline(parent, expires)
	defer cancel()
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		event.Failure = "transport"
		return Result{}, err
	}
	stop := brokerAfterCancel(ctx, func() { conn.Close() })
	defer stop()
	if err := requirePeerUID(conn, b.peerUID); err != nil {
		event.Failure = "peer"
		return Result{}, err
	}
	uid := b.peerUID // authenticated SO_PEERCRED match; never a request field
	event.PeerUID = &uid
	// This startup-bound check is deliberately before frame allocation and JSON
	// decoding. It covers every operation, including read-only projections.
	if err := b.backend.checkAdmission(); err != nil {
		event.Failure = "admission"
		return Result{}, err
	}
	if b.limiter == nil {
		b.limiter = rate.NewLimiter(rate.Every(2*time.Second), 10)
	}
	if !b.limiter.Allow() {
		event.Failure = "rate_limit"
		return Result{}, errors.New("broker rate limit")
	}
	var req brokerRequest
	if err := readBrokerRequest(conn, &req); err != nil {
		event.Failure = "malformed"
		return Result{}, err
	}
	event.request(req)
	if req.Version != brokerVersion || !validRequestID(req.RequestID) {
		event.Failure = "envelope"
		return Result{}, errors.New("unsupported broker envelope")
	}
	now := time.Now()
	if b.seen == nil {
		b.seen = map[string]time.Time{}
	}
	for id, at := range b.seen {
		if now.Sub(at) >= 10*time.Minute {
			delete(b.seen, id)
		}
	}
	if _, seen := b.seen[req.RequestID]; seen || len(b.seen) >= 512 {
		event.Failure = "request_id"
		return Result{}, errors.New("duplicate or exhausted broker request IDs")
	}
	b.seen[req.RequestID] = now
	resp, err := b.dispatch(ctx, req)
	// Reads, previews, conflicts, and rejected mutations are not completed
	// authority uses until their response is released. Suppress all such results
	// on a failed final check, while preserving durable mutation receipts.
	if gateErr := b.backend.checkAdmission(); gateErr != nil && !preservesDurableMutationReceipt(req, resp) {
		resp = brokerResponse{Result: resp.Result, Error: "request rejected"}
		err = gateErr
	}
	resp.Version = brokerVersion
	resp.RequestID = req.RequestID
	event.response(resp, err)
	if e := writeBrokerResponse(conn, resp); e != nil {
		event.Delivery = "failed"
		return resp.Result, e
	}
	if e := conn.CloseWrite(); e != nil {
		event.Delivery = "failed"
		return resp.Result, e
	}
	// A successful socket write is not proof that the client received a receipt.
	event.Delivery = "written"
	return resp.Result, err
}

func readBrokerRequest(src io.Reader, req *brokerRequest) error {
	var header [4]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return wire.ErrFrame
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > brokerCheckFrame {
		return wire.ErrFrame
	}
	frame := make([]byte, int(n)+len(header))
	copy(frame, header[:])
	if _, err := io.ReadFull(src, frame[len(header):]); err != nil {
		return wire.ErrFrame
	}
	var tail [1]byte
	if nread, err := readTail(src, tail[:]); nread != 0 || err != io.EOF {
		return wire.ErrFrame
	}
	if err := wire.Read(bytes.NewReader(frame), req, brokerCheckFrame); err != nil {
		return err
	}
	if req.Operation.Kind != "config.validate" && n > brokerFrame {
		return wire.ErrFrame
	}
	return nil
}

func readTail(src io.Reader, p []byte) (int, error) {
	if reader, ok := src.(interface{ ReadByte() (byte, error) }); ok {
		_, err := reader.ReadByte()
		return 0, err
	}
	return src.Read(p)
}

// preservesDurableMutationReceipt is intentionally narrower than checking
// Result.Save alone: only a mutation may retain its authoritative post-rename
// outcome after admission changes. Read and preview payloads are always
// withheld when the final account check fails.
func preservesDurableMutationReceipt(req brokerRequest, resp brokerResponse) bool {
	switch req.Operation.Kind {
	case "nodes.list", "fallback.get", "revision.reconcile", "nodes.preview", "config.validate":
		return false
	default:
		return resp.Result.Save == Saved || resp.Result.Save == CommitUnknown
	}
}

func requirePeerUID(conn *net.UnixConn, want uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return ErrBrokerPeer
	}
	var got *unix.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) { got, controlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || controlErr != nil || got == nil || uint32(got.Uid) != want {
		return ErrBrokerPeer
	}
	return nil
}
func decodeOperation(w operationWire) (Operation, error) {
	invalid := errors.New("invalid broker operation fields")
	if w.Baseline != "" || w.Candidate != "" || len(w.Payload) != 0 || w.CoreSHA256 != "" {
		return nil, invalid
	}
	switch w.Kind {
	case "nodes.import":
		if len(w.Nodes) == 0 || len(w.Nodes) > MaxNodeBytes || w.Name != "" || len(w.Node) != 0 || w.Group != "" || len(w.Payload) != 0 || w.CoreSHA256 != "" {
			return nil, invalid
		}
		return Import{Nodes: append([]byte(nil), w.Nodes...)}, nil
	case "nodes.update":
		if !validName(w.Name) || len(w.Node) == 0 || len(w.Node) > MaxNodeBytes || len(w.Nodes) != 0 || w.Group != "" || len(w.Payload) != 0 || w.CoreSHA256 != "" {
			return nil, invalid
		}
		return Update{Name: w.Name, Node: append([]byte(nil), w.Node...)}, nil
	case "nodes.delete":
		if !validName(w.Name) || len(w.Node) != 0 || len(w.Nodes) != 0 || w.Group != "" || len(w.Payload) != 0 || w.CoreSHA256 != "" {
			return nil, invalid
		}
		return Delete{Name: w.Name}, nil
	case "fallback.set":
		if !validName(w.Group) || w.Name != "" || len(w.Node) != 0 || len(w.Nodes) != 0 || len(w.Payload) != 0 || w.CoreSHA256 != "" {
			return nil, invalid
		}
		return SetFallback{Group: w.Group}, nil
	default:
		return nil, errors.New("unsupported broker operation")
	}
}
func brokerAfterCancel(ctx context.Context, fn func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); fn() })
	return func() {
		if !stop() {
			<-done
		}
	}
}

// Close does not unlink a systemd-owned endpoint. Cancel active requests first.
func (b *Broker) Close() error {
	if b == nil || b.listener == nil {
		return nil
	}
	b.listener.SetUnlinkOnClose(false)
	return b.listener.Close()
}
