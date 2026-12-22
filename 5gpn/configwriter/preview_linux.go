//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"errors"

	"golang.org/x/sys/unix"
)

type previewWire struct {
	Revision          string   `json:"revision"`
	CandidateRevision string   `json:"candidate_revision"`
	Added             []string `json:"added"`
}

func (b *Backend) previewImport(ctx context.Context, revision string, nodes []byte) (ImportPreview, error) {
	var none ImportPreview
	if err := ctx.Err(); err != nil {
		return none, err
	}
	lease, err := b.beginRelease(ctx)
	if err != nil {
		return none, err
	}
	defer lease.close()
	dir, err := b.openDirectory()
	if err != nil {
		return none, err
	}
	defer unix.Close(dir)
	lock, err := b.acquire(ctx, dir)
	if err != nil {
		return none, err
	}
	defer unix.Close(lock)
	if err = b.checkAdmission(); err != nil {
		return none, err
	}
	raw, st, err := b.readFile(dir, configName)
	if err != nil {
		return none, err
	}
	full, _ := Revisions(raw)
	if full != revision {
		return none, &RevisionConflictError{Current: full}
	}
	op := Import{Nodes: nodes}
	p, err := Prepare(raw, revision, op)
	if err != nil {
		return none, err
	}
	if err = b.validatePlan(ctx, p); err != nil {
		return none, err
	}
	if err = b.checkAdmission(); err != nil {
		return none, err
	}
	if err = b.verifyDirectory(dir); err != nil {
		return none, err
	}
	current, after, err := b.readFile(dir, configName)
	if err != nil {
		return none, err
	}
	if !stableFile(&st, &after) || !bytes.Equal(raw, current) {
		return none, &RevisionConflictError{Current: digest(current)}
	}
	if err = ctx.Err(); err != nil {
		return none, err
	}
	if err = b.checkAdmission(); err != nil {
		return none, err
	}
	old, err := ProjectNodes(raw)
	if err != nil {
		return none, err
	}
	next, err := ProjectNodes(p.candidate)
	if err != nil {
		return none, err
	}
	if len(next.Nodes) < len(old.Nodes) {
		return none, ErrInvalidVerdict
	}
	added := make([]string, 0, len(next.Nodes)-len(old.Nodes))
	for _, n := range next.Nodes[len(old.Nodes):] {
		added = append(added, n.Name)
	}
	if err = b.checkAdmission(); err != nil {
		return none, err
	}
	return ImportPreview{Revision: full, CandidateRevision: p.binding.Candidate, Added: added, Nodes: next.Nodes}, nil
}

func PreviewImportViaBroker(ctx context.Context, revision string, nodes []byte) (ImportPreview, error) {
	return previewImportAt(ctx, BrokerSocket, 0, revision, nodes)
}
func previewImportAt(ctx context.Context, path string, uid uint32, revision string, nodes []byte) (ImportPreview, error) {
	if !fullRevision(revision) || len(nodes) == 0 || len(nodes) > MaxNodeBytes {
		return ImportPreview{}, ErrBrokerRejected
	}
	r, err := readRequestViaBrokerAt(ctx, path, uid, revision, operationWire{Kind: "nodes.preview", Nodes: nodes})
	if err != nil {
		return ImportPreview{}, err
	}
	if r.Preview == nil || r.Nodes == nil || r.Fallback != nil || r.Reconciliation != nil || r.Preview.Revision != revision || !fullRevision(r.Preview.CandidateRevision) || r.Nodes.Revision != r.Preview.CandidateRevision {
		return ImportPreview{}, ErrBrokerRejected
	}
	view, err := r.Nodes.view()
	if err != nil {
		return ImportPreview{}, err
	}
	if len(r.Preview.Added) == 0 || len(r.Preview.Added) > len(view.Nodes) {
		return ImportPreview{}, ErrBrokerRejected
	}
	start := len(view.Nodes) - len(r.Preview.Added)
	for i, name := range r.Preview.Added {
		if !validName(name) || view.Nodes[start+i].Name != name {
			return ImportPreview{}, errors.New("invalid preview names")
		}
	}
	return ImportPreview{Revision: revision, CandidateRevision: r.Preview.CandidateRevision, Added: r.Preview.Added, Nodes: view.Nodes}, nil
}
