//go:build linux

package configwriter

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

var ErrBrokerRejected = errors.New("broker rejected mutation")

// MutateViaBroker never retries or falls back to direct persistence. A failed
// exchange after beginning transmission is conservatively commit_unknown even
// if the broker might not have decoded the request. Caller must reconcile disk
// revision before any deliberate new operation.
func MutateViaBroker(ctx context.Context, revision string, op Operation) (Result, error) {
	return mutateViaBrokerAt(ctx, BrokerSocket, revision, op, 0)
}

// CheckConfigViaBroker submits bounded candidate bytes for a read-only
// independent check. It returns only an exactly bound full-scope receipt; no
// persistence, preview, runtime-apply or mutation state is accepted here.
func CheckConfigViaBroker(ctx context.Context, revision, coreSHA string, candidate []byte) (ConfigCheck, error) {
	return checkConfigViaBrokerAt(ctx, BrokerSocket, 0, revision, coreSHA, candidate)
}

func checkConfigViaBrokerAt(ctx context.Context, path string, brokerUID uint32, revision, coreSHA string, candidate []byte) (ConfigCheck, error) {
	if len(candidate) == 0 || len(candidate) > MaxConfigBytes || !fullRevision(revision) || digest(candidate) != revision || !validDigest256(coreSHA) {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	id, err := newRequestID()
	if err != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	req := brokerRequest{Version: brokerVersion, RequestID: id, Revision: revision, Operation: operationWire{Kind: "config.validate", Payload: append([]byte(nil), candidate...), CoreSHA256: coreSHA}}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	connRaw, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	defer connRaw.Close()
	conn, ok := connRaw.(*net.UnixConn)
	if !ok || requirePeerUID(conn, brokerUID) != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	end, _ := ctx.Deadline()
	if err = conn.SetDeadline(end); err != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	stop := brokerAfterCancel(ctx, func() { _ = conn.Close() })
	defer stop()
	if err = wire.Write(conn, req, brokerCheckFrame); err != nil || conn.CloseWrite() != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	var reply brokerResponse
	if err = wire.Read(conn, &reply, brokerResponseFrame); err != nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	if reply.Version != brokerVersion || reply.RequestID != id || reply.Result.RequestID != id || reply.Result.Save != NotSaved || reply.Result.Runtime != RuntimeNotAttempted || reply.Result.SavedRevision != "" || reply.Result.BaselineRevision != "" || reply.Result.CandidateRevision != "" || reply.Nodes != nil || reply.Preview != nil || reply.Fallback != nil || reply.Reconciliation != nil || reply.ConflictRevision != "" || reply.Error != "" || reply.ConfigCheck == nil {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	check := *reply.ConfigCheck
	if check.Version != 1 || !check.Accepted || check.Revision != revision || check.CoreSHA256 != coreSHA || check.Scope != "full" || !check.CompatibilityComplete {
		return ConfigCheck{}, ErrConfigCheckUnavailable
	}
	return check, nil
}

func mutateViaBrokerAt(ctx context.Context, path, revision string, op Operation, brokerUID uint32) (Result, error) {
	result := Result{Save: NotSaved, Runtime: RuntimeNotAttempted}
	w, err := encodeOperation(op)
	if err != nil {
		return result, err
	}
	if _, err = decodeOperation(w); err != nil {
		return result, err
	}
	id, err := newRequestID()
	if err != nil {
		return result, err
	}
	result.RequestID = id
	req := brokerRequest{Version: brokerVersion, RequestID: id, Revision: revision, Operation: w}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connRaw, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return result, err
	}
	defer connRaw.Close()
	conn, ok := connRaw.(*net.UnixConn)
	if !ok {
		return result, ErrBrokerPeer
	}
	if err = requirePeerUID(conn, brokerUID); err != nil {
		return result, err
	}
	end, _ := ctx.Deadline()
	if err = conn.SetDeadline(end); err != nil {
		return result, err
	}
	stop := brokerAfterCancel(ctx, func() { conn.Close() })
	defer stop()
	// From this point the exact server effect is unknown until a valid receipt.
	result.Save = CommitUnknown
	if err = wire.Write(conn, req, brokerFrame); err != nil {
		return result, ErrCommitUnknown
	}
	if err = conn.CloseWrite(); err != nil {
		return result, ErrCommitUnknown
	}
	var reply brokerResponse
	if err = wire.Read(conn, &reply, brokerResponseFrame); err != nil {
		return result, ErrCommitUnknown
	}
	if reply.Version != brokerVersion || reply.RequestID != id || reply.Result.RequestID != id || reply.Preview != nil || reply.Nodes != nil || reply.Fallback != nil || reply.Reconciliation != nil || reply.ConfigCheck != nil {
		return result, ErrCommitUnknown
	}
	r := reply.Result
	if r.Runtime != RuntimeNotAttempted {
		return result, ErrCommitUnknown
	}
	if r.Save != NotSaved {
		expected := r.BaselineRevision
		if _, short := op.(SetFallback); short && len(expected) == 64 {
			expected = expected[:32]
		}
		if expected != revision {
			return result, ErrCommitUnknown
		}
	}
	switch r.Save {
	case Saved:
		if reply.Error != "" || !fullRevision(r.SavedRevision) || r.SavedRevision != r.CandidateRevision || !fullRevision(r.BaselineRevision) {
			return result, ErrCommitUnknown
		}
	case NotSaved:
		if reply.Error == "" || r.SavedRevision != "" {
			return result, ErrCommitUnknown
		}
	case CommitUnknown:
		if reply.Error == "" || !fullRevision(r.BaselineRevision) || !fullRevision(r.CandidateRevision) {
			return result, ErrCommitUnknown
		}
	default:
		return result, ErrCommitUnknown
	}
	if reply.ConflictRevision != "" {
		if r.Save != NotSaved || reply.Error != "revision conflict" || !fullRevision(reply.ConflictRevision) {
			return result, ErrCommitUnknown
		}
		current := reply.ConflictRevision
		if _, short := op.(SetFallback); short {
			current = current[:32]
		}
		return r, &RevisionConflictError{Current: current}
	}
	if reply.Error == "revision conflict" {
		return result, ErrCommitUnknown
	}
	if r.Save == CommitUnknown {
		return r, ErrCommitUnknown
	}
	if reply.Error != "" {
		return r, ErrBrokerRejected
	}
	return r, nil
}
func fullRevision(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func encodeOperation(op Operation) (operationWire, error) {
	copied, err := copyOperation(op)
	if err != nil {
		return operationWire{}, err
	}
	switch o := copied.(type) {
	case Import:
		return operationWire{Kind: "nodes.import", Nodes: o.Nodes}, nil
	case Update:
		return operationWire{Kind: "nodes.update", Name: o.Name, Node: o.Node}, nil
	case Delete:
		return operationWire{Kind: "nodes.delete", Name: o.Name}, nil
	case SetFallback:
		return operationWire{Kind: "fallback.set", Group: o.Group}, nil
	}
	return operationWire{}, ErrBrokerRejected
}
