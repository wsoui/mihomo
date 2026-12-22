//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type configCheckDouble struct {
	calls atomic.Int32
	fail  bool
	want  []byte
}

func (w *configCheckDouble) Validate(context.Context, Binding, []byte, []byte, []byte) (Verdict, error) {
	return Verdict{}, errors.New("ordinary validator must not grant full config check")
}

func configCheckCall(t *testing.T, b *Broker, path string, uid uint32, revision, core string, candidate []byte) (ConfigCheck, error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := b.ServeOne(context.Background()); done <- err }()
	check, err := checkConfigViaBrokerAt(context.Background(), path, uid, revision, core, candidate)
	serverErr := <-done
	if check.Accepted && serverErr != nil {
		t.Fatalf("server rejected accepted check: %v", serverErr)
	}
	if !check.Accepted && serverErr == nil {
		t.Fatal("server accepted rejected check")
	}
	return check, err
}

func (w *configCheckDouble) ValidateConfig(_ context.Context, b Binding, candidate, operation []byte) (Verdict, error) {
	w.calls.Add(1)
	if !bytes.Equal(candidate, w.want) || string(operation) != `{"Kind":"config.validate","Payload":{}}` || b.Baseline != b.Candidate || digest(candidate) != b.Baseline || b.Policy != Policy {
		return Verdict{}, ErrInvalidVerdict
	}
	if w.fail {
		return Verdict{}, errors.New("synthetic validator rejection")
	}
	return Verdict{Binding: b, Approved: true}, nil
}

func TestConfigCheckViaBrokerReadOnlySocketAndBinding(t *testing.T) {
	backend, dir := diskBackend(t)
	candidate := []byte(fixture)
	core := strings.Repeat("b", 64)
	worker := &configCheckDouble{want: candidate}
	backend.validator = worker
	backend.coreSHA256 = core
	backend.admission = func() error { return nil }
	before, err := os.ReadFile(filepath.Join(dir, configName))
	if err != nil {
		t.Fatal(err)
	}
	entriesBefore, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var beforeNames []string
	for _, e := range entriesBefore {
		beforeNames = append(beforeNames, e.Name())
	}
	path := shortAdmissionSocket(t, "check")
	b, closeBroker := testBrokerWithGate(t, backend, path, func() error { return nil })
	defer closeBroker()
	revision := digest(candidate)
	got, err := configCheckCall(t, b, path, uint32(os.Geteuid()), revision, core, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if got != (ConfigCheck{Version: 1, Accepted: true, Revision: revision, CoreSHA256: core, Scope: "full", CompatibilityComplete: true}) {
		t.Fatalf("unexpected receipt: %+v", got)
	}
	if worker.calls.Load() != 1 {
		t.Fatalf("worker calls=%d", worker.calls.Load())
	}
	after, err := os.ReadFile(filepath.Join(dir, configName))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("configuration changed: %v", err)
	}
	entriesAfter, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var afterNames []string
	for _, e := range entriesAfter {
		afterNames = append(afterNames, e.Name())
	}
	if strings.Join(beforeNames, "\x00") != strings.Join(afterNames, "\x00") {
		t.Fatalf("check created filesystem entries: before=%v after=%v", beforeNames, afterNames)
	}
	_ = b
}

func TestConfigCheckViaBrokerRejectsUnboundAndNegativeInputs(t *testing.T) {
	backend, _ := diskBackend(t)
	candidate := []byte(fixture)
	core := strings.Repeat("c", 64)
	worker := &configCheckDouble{want: candidate}
	backend.validator = worker
	backend.coreSHA256 = core
	backend.admission = func() error { return nil }
	path := shortAdmissionSocket(t, "check-reject")
	b, closeBroker := testBrokerWithGate(t, backend, path, func() error { return nil })
	defer closeBroker()
	revision := digest(candidate)
	if _, err := configCheckCall(t, b, path, uint32(os.Geteuid()), revision, strings.Repeat("d", 64), candidate); !errors.Is(err, ErrConfigCheckUnavailable) {
		t.Fatalf("unbound core accepted: %v", err)
	}
	worker.fail = true
	if _, err := configCheckCall(t, b, path, uint32(os.Geteuid()), revision, core, candidate); !errors.Is(err, ErrConfigCheckUnavailable) {
		t.Fatalf("negative verdict accepted: %v", err)
	}
	if _, err := configCheckCall(t, b, path, 0, revision, core, candidate); !errors.Is(err, ErrConfigCheckUnavailable) {
		t.Fatalf("caller-chosen peer uid accepted: %v", err)
	}
	if _, err := configCheckCall(t, b, path, uint32(os.Geteuid()), strings.Repeat("0", 64), core, candidate); !errors.Is(err, ErrConfigCheckUnavailable) {
		t.Fatalf("revision mismatch accepted: %v", err)
	}
}

func TestConfigCheckRejectsOversizedCandidateBeforeBrokerIO(t *testing.T) {
	if _, err := CheckConfigViaBroker(context.Background(), strings.Repeat("a", 64), strings.Repeat("b", 64), bytes.Repeat([]byte{'x'}, MaxConfigBytes+1)); !errors.Is(err, ErrConfigCheckUnavailable) {
		t.Fatalf("oversized candidate reached broker: %v", err)
	}
}

func TestConfigCheckFullCandidateFrameBoundary(t *testing.T) {
	backend, _ := diskBackend(t)
	candidate := bytes.Repeat([]byte{'x'}, MaxConfigBytes)
	core := strings.Repeat("e", 64)
	worker := &configCheckDouble{want: candidate}
	backend.validator = worker
	backend.coreSHA256 = core
	backend.admission = func() error { return nil }
	path := shortAdmissionSocket(t, "check-max")
	b, closeBroker := testBrokerWithGate(t, backend, path, func() error { return nil })
	defer closeBroker()
	if _, err := configCheckCall(t, b, path, uint32(os.Geteuid()), digest(candidate), core, candidate); err != nil {
		t.Fatalf("max bounded check frame rejected: %v", err)
	}
}
