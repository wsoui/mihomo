//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

// Scalar display fields use a closed tagged wire representation. Arbitrary JSON
// interfaces/null would weaken strict control decoding; Config remains complete
// authorized node YAML and is never reconstructed from these display fields.
type scalarWire struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
}
type nodeWire struct {
	Name      string     `json:"name"`
	Type      string     `json:"type"`
	Server    scalarWire `json:"server"`
	Port      scalarWire `json:"port"`
	InProxies bool       `json:"in_proxies"`
	Config    string     `json:"config"`
}
type nodesWire struct {
	Revision string     `json:"revision"`
	Group    string     `json:"group"`
	Nodes    []nodeWire `json:"nodes"`
}

func scalarToWire(v any) (scalarWire, error) {
	s := scalarWire{}
	switch v := v.(type) {
	case nil:
		s.Kind = "none"
	case string:
		s.Kind = "string"
		s.Text = v
	case bool:
		s.Kind = "bool"
		s.Text = strconv.FormatBool(v)
	case int64:
		s.Kind = "int"
		s.Text = strconv.FormatInt(v, 10)
	case uint64:
		s.Kind = "uint"
		s.Text = strconv.FormatUint(v, 10)
	case float64:
		s.Kind = "float"
		s.Text = strconv.FormatFloat(v, 'g', -1, 64)
	case time.Time:
		s.Kind = "time"
		s.Text = v.Format(time.RFC3339Nano)
	default:
		return s, ErrBrokerRejected
	}
	return s, nil
}
func (s scalarWire) value() (any, error) {
	switch s.Kind {
	case "none":
		if s.Text == "" {
			return nil, nil
		}
	case "string":
		return s.Text, nil
	case "bool":
		return strconv.ParseBool(s.Text)
	case "int":
		return strconv.ParseInt(s.Text, 10, 64)
	case "uint":
		return strconv.ParseUint(s.Text, 10, 64)
	case "float":
		return strconv.ParseFloat(s.Text, 64)
	case "time":
		return time.Parse(time.RFC3339Nano, s.Text)
	}
	return nil, ErrBrokerRejected
}
func packNodes(v NodesView) (*nodesWire, error) {
	w := &nodesWire{Revision: v.Revision, Group: v.Group, Nodes: []nodeWire{}}
	for _, n := range v.Nodes {
		s, e := scalarToWire(n.Server)
		if e != nil {
			return nil, e
		}
		p, e := scalarToWire(n.Port)
		if e != nil {
			return nil, e
		}
		w.Nodes = append(w.Nodes, nodeWire{n.Name, n.Type, s, p, n.InProxies, n.Config})
	}
	return w, nil
}
func (w *nodesWire) view() (NodesView, error) {
	v := NodesView{Revision: w.Revision, Group: w.Group, Nodes: []NodeView{}}
	if !fullRevision(v.Revision) || v.Group != "Proxies" || len(w.Nodes) > MaxStaticNodes {
		return NodesView{}, ErrBrokerRejected
	}
	for _, n := range w.Nodes {
		s, e := n.Server.value()
		if e != nil {
			return NodesView{}, e
		}
		p, e := n.Port.value()
		if e != nil {
			return NodesView{}, e
		}
		v.Nodes = append(v.Nodes, NodeView{n.Name, n.Type, s, p, n.InProxies, n.Config})
	}
	return v, nil
}
func validRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func newRequestID() (string, error) {
	var id [16]byte
	if _, e := rand.Read(id[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(id[:]), nil
}

func (b *Broker) dispatch(ctx context.Context, req brokerRequest) (brokerResponse, error) {
	resp := brokerResponse{Result: Result{RequestID: req.RequestID, Save: NotSaved, Runtime: RuntimeNotAttempted}}
	w := req.Operation
	fail := func(e error) (brokerResponse, error) { resp.Error = "request rejected"; return resp, e }
	if w.Kind != "config.validate" && w.Payload != nil {
		return fail(ErrBrokerRejected)
	}
	if w.Kind != "config.validate" && w.CoreSHA256 != "" {
		return fail(ErrBrokerRejected)
	}
	switch w.Kind {
	case "nodes.preview":
		if !fullRevision(req.Revision) || len(w.Nodes) == 0 || len(w.Nodes) > MaxNodeBytes || w.Name != "" || len(w.Node) != 0 || w.Group != "" || w.Baseline != "" || w.Candidate != "" {
			return fail(ErrBrokerRejected)
		}
		v, e := b.backend.previewImport(ctx, req.Revision, w.Nodes)
		if e != nil {
			var conflict *RevisionConflictError
			if errors.As(e, &conflict) && fullRevision(conflict.Current) {
				resp.Error = "revision conflict"
				resp.ConflictRevision = conflict.Current
				return resp, e
			}
			return fail(e)
		}
		resp.Nodes, e = packNodes(NodesView{Revision: v.CandidateRevision, Group: "Proxies", Nodes: v.Nodes})
		if e != nil {
			return fail(e)
		}
		resp.Preview = &previewWire{Revision: v.Revision, CandidateRevision: v.CandidateRevision, Added: v.Added}
		return resp, nil
	case "config.validate":
		if w.Payload == nil || len(w.Payload) == 0 || len(w.Payload) > MaxConfigBytes || !fullRevision(req.Revision) || !validDigest256(w.CoreSHA256) || w.Nodes != nil || w.Node != nil || w.Name != "" || w.Group != "" || w.Baseline != "" || w.Candidate != "" {
			return fail(ErrConfigCheckUnavailable)
		}
		check, e := b.backend.checkConfig(ctx, req.Revision, w.CoreSHA256, w.Payload)
		if e != nil {
			return fail(e)
		}
		resp.ConfigCheck = &check
		return resp, nil
	case "nodes.list", "fallback.get", "revision.reconcile":
		if req.Revision != "" || w.Name != "" || w.Group != "" || len(w.Node) != 0 || len(w.Nodes) != 0 || len(w.Payload) != 0 || w.CoreSHA256 != "" {
			return fail(ErrBrokerRejected)
		}
		if w.Kind == "revision.reconcile" {
			if !publicBaselineRevision(w.Baseline) || (w.Candidate != "" && !fullRevision(w.Candidate)) {
				return fail(ErrBrokerRejected)
			}
		} else if w.Baseline != "" || w.Candidate != "" {
			return fail(ErrBrokerRejected)
		}
		raw, e := b.backend.Read(ctx)
		if e != nil {
			return fail(e)
		}
		switch w.Kind {
		case "nodes.list":
			v, e := ProjectNodes(raw)
			if e != nil {
				return fail(e)
			}
			resp.Nodes, e = packNodes(v)
			if e != nil {
				return fail(e)
			}
		case "fallback.get":
			v, e := ProjectFallback(raw)
			if e != nil {
				return fail(e)
			}
			resp.Fallback = &v
		case "revision.reconcile":
			revision, _ := Revisions(raw)
			resp.Reconciliation = &Reconciliation{Revision: revision, BaselineMatch: baselineMatches(revision, w.Baseline), CandidateKnown: w.Candidate != "", CandidateMatch: w.Candidate != "" && revision == w.Candidate}
		}
		return resp, nil
	default:
		op, e := decodeOperation(w)
		if e != nil {
			return fail(e)
		}
		resp.Result, e = b.backend.Mutate(ctx, req.Revision, op)
		resp.Result.RequestID = req.RequestID
		if e != nil {
			resp.Error = "mutation rejected"
			var conflict *RevisionConflictError
			if resp.Result.Save == NotSaved && errors.As(e, &conflict) && fullRevision(conflict.Current) {
				resp.Error = "revision conflict"
				resp.ConflictRevision = conflict.Current
			}
		}
		return resp, e
	}
}

// Two-pass bounded encoding marshals at most one node at a time, never a
// second complete escaped NodesView. Oversized views fail, never truncate.
type budgetWriter struct {
	dst   io.Writer
	n     uint64
	limit uint64
}

func (w *budgetWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > w.limit-w.n {
		return 0, wire.ErrFrame
	}
	n, e := w.dst.Write(p)
	w.n += uint64(n)
	return n, e
}
func encodeBrokerResponse(dst io.Writer, v brokerResponse) error {
	nodes := v.Nodes
	v.Nodes = nil
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	write := func(p []byte) error { _, e := io.Copy(dst, bytes.NewReader(p)); return e }
	if nodes == nil {
		return write(raw)
	}
	if e = write(raw[:len(raw)-1]); e != nil {
		return e
	}
	head, e := json.Marshal(struct {
		Revision string `json:"revision"`
		Group    string `json:"group"`
	}{nodes.Revision, nodes.Group})
	if e != nil {
		return e
	}
	if e = write([]byte(",\"nodes\":")); e != nil {
		return e
	}
	if e = write(head[:len(head)-1]); e != nil {
		return e
	}
	if e = write([]byte(",\"nodes\":[")); e != nil {
		return e
	}
	for i, n := range nodes.Nodes {
		if i > 0 {
			if e = write([]byte(",")); e != nil {
				return e
			}
		}
		raw, e = json.Marshal(n)
		if e != nil {
			return e
		}
		if e = write(raw); e != nil {
			return e
		}
	}
	return write([]byte("]}}"))
}
func writeBrokerResponse(dst io.Writer, v brokerResponse) error {
	count := &budgetWriter{dst: io.Discard, limit: brokerResponseFrame}
	if e := encodeBrokerResponse(count, v); e != nil {
		return e
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(count.n))
	if _, e := io.Copy(dst, bytes.NewReader(header[:])); e != nil {
		return e
	}
	out := &budgetWriter{dst: dst, limit: count.n}
	if e := encodeBrokerResponse(out, v); e != nil {
		return e
	}
	if out.n != count.n {
		return wire.ErrFrame
	}
	return nil
}

// ListNodesViaBroker preserves the existing authorized full node view. Callers
// must retain their existing management authorization; this is not a public API.
func ListNodesViaBroker(ctx context.Context) (NodesView, error) {
	return listNodesAt(ctx, BrokerSocket, 0)
}
func listNodesAt(ctx context.Context, path string, uid uint32) (NodesView, error) {
	r, e := readViaBrokerAt(ctx, path, uid, operationWire{Kind: "nodes.list"})
	if e != nil {
		return NodesView{}, e
	}
	if r.Preview != nil || r.Nodes == nil || r.Fallback != nil || r.Reconciliation != nil || r.ConfigCheck != nil {
		return NodesView{}, ErrBrokerRejected
	}
	return r.Nodes.view()
}
func GetFallbackViaBroker(ctx context.Context) (FallbackView, error) {
	r, e := readViaBrokerAt(ctx, BrokerSocket, 0, operationWire{Kind: "fallback.get"})
	if e != nil {
		return FallbackView{}, e
	}
	if r.Preview != nil || r.Nodes != nil || r.Fallback == nil || r.Reconciliation != nil || r.ConfigCheck != nil || !fullRevision(r.Fallback.Revision+r.Fallback.Revision) || !validName(r.Fallback.Group) {
		return FallbackView{}, ErrBrokerRejected
	}
	return *r.Fallback, nil
}

// ReconcileViaBroker accepts an empty candidate after a lost response. It
// observes whether the full node or historical short fallback baseline is still
// present; a changed baseline does NOT identify this request as the writer.
func ReconcileViaBroker(ctx context.Context, baseline, candidate string) (Reconciliation, error) {
	return reconcileAt(ctx, BrokerSocket, 0, baseline, candidate)
}
func publicBaselineRevision(s string) bool {
	return fullRevision(s) || (len(s) == 32 && fullRevision(s+s))
}
func baselineMatches(full, baseline string) bool {
	if len(baseline) == 32 {
		return len(full) == 64 && full[:32] == baseline
	}
	return full == baseline
}
func reconcileAt(ctx context.Context, path string, uid uint32, baseline, candidate string) (Reconciliation, error) {
	if !publicBaselineRevision(baseline) || (candidate != "" && !fullRevision(candidate)) {
		return Reconciliation{}, ErrBrokerRejected
	}
	r, e := readViaBrokerAt(ctx, path, uid, operationWire{Kind: "revision.reconcile", Baseline: baseline, Candidate: candidate})
	if e != nil {
		return Reconciliation{}, e
	}
	v := r.Reconciliation
	if r.Preview != nil || r.Nodes != nil || r.Fallback != nil || r.ConfigCheck != nil || v == nil || !fullRevision(v.Revision) || v.BaselineMatch != baselineMatches(v.Revision, baseline) || v.CandidateKnown != (candidate != "") || v.CandidateMatch != (candidate != "" && v.Revision == candidate) {
		return Reconciliation{}, ErrBrokerRejected
	}
	return *v, nil
}
func readViaBrokerAt(ctx context.Context, path string, uid uint32, op operationWire) (brokerResponse, error) {
	return readRequestViaBrokerAt(ctx, path, uid, "", op)
}
func readRequestViaBrokerAt(ctx context.Context, path string, uid uint32, revision string, op operationWire) (brokerResponse, error) {
	if op.Kind == "config.validate" {
		return brokerResponse{}, ErrBrokerRejected
	}
	id, e := newRequestID()
	if e != nil {
		return brokerResponse{}, e
	}
	req := brokerRequest{Version: brokerVersion, RequestID: id, Revision: revision, Operation: op}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, e := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if e != nil {
		return brokerResponse{}, e
	}
	defer c.Close()
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return brokerResponse{}, ErrBrokerPeer
	}
	if e = requirePeerUID(conn, uid); e != nil {
		return brokerResponse{}, e
	}
	end, _ := ctx.Deadline()
	if e = conn.SetDeadline(end); e != nil {
		return brokerResponse{}, e
	}
	stop := brokerAfterCancel(ctx, func() { conn.Close() })
	defer stop()
	if e = wire.Write(conn, req, brokerFrame); e != nil {
		return brokerResponse{}, e
	}
	if e = conn.CloseWrite(); e != nil {
		return brokerResponse{}, e
	}
	var r brokerResponse
	if e = wire.Read(conn, &r, brokerResponseFrame); e != nil {
		return brokerResponse{}, e
	}
	if r.Version != brokerVersion || r.RequestID != id || r.Result.RequestID != id || r.Result.Save != NotSaved || r.Result.Runtime != RuntimeNotAttempted || r.Result.BaselineRevision != "" || r.Result.CandidateRevision != "" || r.Result.SavedRevision != "" {
		return brokerResponse{}, ErrBrokerRejected
	}
	if r.ConfigCheck != nil {
		return brokerResponse{}, ErrBrokerRejected
	}
	if r.ConflictRevision != "" {
		if op.Kind != "nodes.preview" || r.Error != "revision conflict" || !fullRevision(r.ConflictRevision) || r.Nodes != nil || r.Preview != nil || r.Fallback != nil || r.Reconciliation != nil {
			return brokerResponse{}, ErrBrokerRejected
		}
		return brokerResponse{}, &RevisionConflictError{Current: r.ConflictRevision}
	}
	if r.Error != "" {
		return brokerResponse{}, errors.New("broker rejected read")
	}
	return r, nil
}
