//go:build linux

package configwriter

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

const previewPayload = "proxies:\n  - {name: gamma, type: http, server: example.invalid, port: 80, password: synthetic-preview-secret}\n"

func TestBrokerPreviewValidatesWithoutPublication(t *testing.T) {
	b, path := protocolBroker(t)
	rev, _ := Revisions([]byte(fixture))
	done := make(chan error, 1)
	go func() { _, e := b.ServeOne(context.Background()); done <- e }()
	v, e := previewImportAt(context.Background(), path, uint32(os.Geteuid()), rev, []byte(previewPayload))
	if e != nil || v.Revision != rev || !fullRevision(v.CandidateRevision) || v.CandidateRevision == rev || len(v.Added) != 1 || v.Added[0] != "gamma" || len(v.Nodes) != 3 || !strings.Contains(v.Nodes[2].Config, "synthetic-preview-secret") {
		t.Fatalf("%+v %v", v, e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	raw, e := b.backend.Read(context.Background())
	if e != nil || string(raw) != fixture {
		t.Fatal("preview published", e)
	}
	entries, e := os.ReadDir(b.backend.directory)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupPrefix) || strings.HasPrefix(entry.Name(), candidatePrefix) {
			t.Fatal("preview created transaction artifact")
		}
	}
}

func TestBrokerPreviewRejectsUnapprovedAndStale(t *testing.T) {
	for _, mode := range []string{"validator", "stale"} {
		t.Run(mode, func(t *testing.T) {
			b, path := protocolBroker(t)
			rev, _ := Revisions([]byte(fixture))
			if mode == "validator" {
				b.backend.validator = workerFunc(func(context.Context, Binding, []byte, []byte) (Verdict, error) { return Verdict{}, ErrInvalidVerdict })
			} else {
				rev = strings.Repeat("0", 64)
			}
			done := make(chan error, 1)
			go func() { _, e := b.ServeOne(context.Background()); done <- e }()
			v, e := previewImportAt(context.Background(), path, uint32(os.Geteuid()), rev, []byte(previewPayload))
			if e == nil || v.CandidateRevision != "" {
				t.Fatal("unapproved preview", v, e)
			}
			if mode == "stale" {
				var conflict *RevisionConflictError
				if !errors.As(e, &conflict) || !fullRevision(conflict.Current) {
					t.Fatal(e)
				}
			}
			if e := <-done; e == nil {
				t.Fatal("broker accepted rejection")
			}
			raw, e := b.backend.Read(context.Background())
			if e != nil || string(raw) != fixture {
				t.Fatal("rejected preview published", e)
			}
		})
	}
}
