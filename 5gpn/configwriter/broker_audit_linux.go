//go:build linux

package configwriter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Standard-library preflight: encoding/json supplies fixed-struct JSON lines;
// a buffered channel supplies bounded, nonblocking handoff. log.Logger alone
// serializes writes but can block request handling on a stalled journal. No
// logging dependency, dynamic fields, or request-path writer callback is needed.
const brokerAuditCapacity = 64
const brokerAuditMaxElapsedUS = 60_000_000

// brokerAuditEvent is deliberately not a map or an exported input surface.
// Every string is selected from a closed enum or syntactically validated ID /
// full lowercase SHA-256. Never add errors, payloads, names, paths or URLs.
type brokerAuditEvent struct {
	Version      int     `json:"version"`
	Event        string  `json:"event"`
	PeerUID      *uint32 `json:"peer_uid"`
	Operation    string  `json:"operation"`
	RequestID    string  `json:"request_id,omitempty"`
	Baseline     string  `json:"baseline_sha256,omitempty"`
	Candidate    string  `json:"candidate_sha256,omitempty"`
	Saved        string  `json:"saved_sha256,omitempty"`
	Result       string  `json:"result"`
	Outcome      string  `json:"outcome"`
	Failure      string  `json:"failure"`
	Delivery     string  `json:"delivery"`
	ElapsedUS    int64   `json:"elapsed_us"`
	DroppedTotal uint64  `json:"dropped_total"`
}

// BrokerAudit is best-effort telemetry, never a durable receipt or an authority
// gate. Its fixed 64-entry queue drops the newest event on overflow or
// concurrent handoff contention rather than waiting; Dropped
// saturates at uint64 max and is copied into subsequent JSON records. Writer
// failures and queued records abandoned at Close also count as drops. There is
// no retry, disk spool, or logger fallback. A blocked writer occupies at most
// one lifetime consumer goroutine, never one goroutine per request. Close does
// not wait for that writer; process exit reclaims it. A stalled/failed journal
// may therefore lose all later telemetry, including the final loss count.
type BrokerAudit struct {
	queue   chan brokerAuditEvent
	stop    chan struct{}
	once    sync.Once
	offerMu sync.Mutex // never held across writer I/O; offer uses TryLock
	closed  atomic.Bool
	dropped atomic.Uint64
}

// NewBrokerAudit starts exactly one bounded consumer. The writer is invoked
// only by that consumer, never by the broker request/accept hot paths. The fixed
// broker entrypoint supplies os.Stderr, captured by the service journal.
func NewBrokerAudit(dst io.Writer) *BrokerAudit {
	a := &BrokerAudit{queue: make(chan brokerAuditEvent, brokerAuditCapacity), stop: make(chan struct{})}
	go a.consume(dst)
	return a
}

func (a *BrokerAudit) consume(dst io.Writer) {
	if dst == nil {
		dst = io.Discard
	}
	enc := json.NewEncoder(dst)
	for {
		select {
		case <-a.stop:
			return
		default:
		}
		select {
		case <-a.stop:
			return
		case event := <-a.queue:
			if a.closed.Load() {
				a.drop(1)
				continue
			}
			event.DroppedTotal = a.Dropped()
			if enc.Encode(event) != nil {
				a.drop(1)
			}
		}
	}
}

// Dropped reports a saturating, process-local count, not journal durability.
func (a *BrokerAudit) Dropped() uint64 {
	if a == nil {
		return 0
	}
	return a.dropped.Load()
}
func (a *BrokerAudit) drop(n uint64) {
	for {
		old := a.dropped.Load()
		next := old + n
		if next < old {
			next = ^uint64(0)
		}
		if a.dropped.CompareAndSwap(old, next) {
			return
		}
	}
}
func (a *BrokerAudit) offer(event brokerAuditEvent) {
	if a == nil {
		return
	}
	if !a.offerMu.TryLock() {
		a.drop(1)
		return
	}
	defer a.offerMu.Unlock()
	if a.closed.Load() {
		a.drop(1)
		return
	}
	select {
	case a.queue <- event:
	default:
		a.drop(1)
	}
}

// Close abandons queued telemetry without waiting for a potentially blocked
// journal write. It is safe to call repeatedly, also while Serve is stopping.
func (a *BrokerAudit) Close() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		a.offerMu.Lock()
		defer a.offerMu.Unlock()
		a.closed.Store(true)
		close(a.stop)
		for i := 0; i < brokerAuditCapacity; i++ {
			select {
			case <-a.queue:
				a.drop(1)
			default:
				return
			}
		}
	})
}

// SetAudit binds an optional process-lifetime sink before serving. It cannot
// replace an existing sink or race a running Serve / ServeOne.
func (b *Broker) SetAudit(a *BrokerAudit) error {
	if b == nil || a == nil || !b.mu.TryLock() {
		return errors.New("broker audit unavailable")
	}
	defer b.mu.Unlock()
	if b.audit != nil {
		return errors.New("broker audit already bound")
	}
	b.audit = a
	return nil
}
func newBrokerAuditEvent() brokerAuditEvent {
	return brokerAuditEvent{Version: 1, Event: "broker_transaction", Operation: "unknown", Result: "not_saved", Outcome: "rejected", Failure: "internal", Delivery: "not_attempted"}
}
func (b *Broker) emitAudit(event brokerAuditEvent, started time.Time) {
	if b.audit == nil {
		return
	}
	elapsed := time.Since(started).Microseconds()
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed > brokerAuditMaxElapsedUS {
		elapsed = brokerAuditMaxElapsedUS
	}
	event.ElapsedUS = elapsed
	b.audit.offer(event)
}
func auditOperation(kind string) string {
	switch kind {
	case "nodes.import", "nodes.update", "nodes.delete", "fallback.set", "nodes.list", "fallback.get", "revision.reconcile", "nodes.preview", "config.validate":
		return kind
	default:
		return "unknown"
	}
}
func auditHash(s string) string {
	if fullRevision(s) {
		return s
	}
	return ""
}
func (event *brokerAuditEvent) request(req brokerRequest) {
	event.Operation = auditOperation(req.Operation.Kind)
	if validRequestID(req.RequestID) {
		event.RequestID = req.RequestID
	}
	event.Baseline = auditHash(req.Revision)
	if req.Operation.Kind == "revision.reconcile" {
		event.Baseline = auditHash(req.Operation.Baseline)
		event.Candidate = auditHash(req.Operation.Candidate)
	}
}
func (event *brokerAuditEvent) response(resp brokerResponse, err error) {
	event.Failure = auditFailure(err)
	if err == nil {
		event.Outcome = "accepted"
	}
	switch resp.Result.Save {
	case Saved:
		event.Result, event.Outcome = "saved", "accepted"
	case CommitUnknown:
		event.Result, event.Outcome = "commit_unknown", "uncertain"
	}
	if s := auditHash(resp.Result.BaselineRevision); s != "" {
		event.Baseline = s
	}
	if s := auditHash(resp.Result.CandidateRevision); s != "" {
		event.Candidate = s
	}
	event.Saved = auditHash(resp.Result.SavedRevision)
	if resp.Preview != nil {
		event.Baseline = auditHash(resp.Preview.Revision)
		event.Candidate = auditHash(resp.Preview.CandidateRevision)
	}
	if resp.ConfigCheck != nil {
		event.Candidate = auditHash(resp.ConfigCheck.Revision)
	}
}
func auditFailure(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, ErrBrokerPeer):
		return "peer"
	case errors.Is(err, ErrAdmissionUnavailable):
		return "admission"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrCommitUnknown):
		return "commit_unknown"
	case errors.Is(err, ErrInvalidVerdict), errors.Is(err, ErrValidatorUnavailable), errors.Is(err, ErrConfigCheckUnavailable):
		return "validation"
	case errors.Is(err, ErrUnsafeFilesystem), errors.Is(err, ErrWriteFailed), errors.Is(err, ErrBackupScanLimit):
		return "filesystem"
	default:
		return "rejected"
	}
}
