package api

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/5gpn/configwriter"
	"github.com/metacubex/mihomo/config"
)

func fullDigest(raw []byte) string { full, _ := configwriter.Revisions(raw); return full }

func TestApplySavedRuntimeRevisionFencesSequencingDouble(t *testing.T) {
	raw := []byte("baseline")
	expected := fullDigest(raw)
	reads, parsed, applied := 0, 0, 0
	var serial sync.Mutex
	read := func() ([]byte, error) { reads++; return append([]byte(nil), raw...), nil }
	parse := func([]byte) (*config.Config, error) { parsed++; return &config.Config{}, nil }
	apply := verifiedApplyDouble(func(*config.Config) error { applied++; return nil })
	if err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{ExpectedRevision: expected}, func() bool { return false }, read, parse, apply, &serial); err != nil {
		t.Fatal(err)
	}
	if reads != 4 || parsed != 1 || applied != 1 {
		t.Fatalf("reads=%d parsed=%d applied=%d", reads, parsed, applied)
	}
}
func TestApplySavedRuntimeRejectsRootBeforeReadOrParse(t *testing.T) {
	reads := 0
	err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{ExpectedRevision: strings.Repeat("a", 64)}, func() bool { return true }, func() ([]byte, error) { reads++; return []byte("canary"), nil }, func([]byte) (*config.Config, error) { t.Fatal("parsed root input"); return nil, nil }, verifiedApplyDouble(func(*config.Config) error { t.Fatal("applied root input"); return nil }), &sync.Mutex{})
	if !errors.Is(err, ErrRuntimeIdentity) || reads != 0 {
		t.Fatalf("err=%v reads=%d", err, reads)
	}
}
func TestApplySavedRuntimeRejectsInvalidReceiptBeforeRead(t *testing.T) {
	reads := 0
	err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{ExpectedRevision: "baseline"}, func() bool { return false }, func() ([]byte, error) { reads++; return nil, nil }, func([]byte) (*config.Config, error) { return nil, nil }, verifiedApplyDouble(func(*config.Config) error { return nil }), &sync.Mutex{})
	if !errors.Is(err, ErrRuntimeRevision) || reads != 0 {
		t.Fatalf("err=%v reads=%d", err, reads)
	}
}
func TestApplySavedRuntimeRejectsChangedDiskBeforeParse(t *testing.T) {
	first, second := []byte("baseline"), []byte("changed")
	expected := fullDigest(first)
	reads := 0
	err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{ExpectedRevision: expected}, func() bool { return false }, func() ([]byte, error) {
		reads++
		if reads == 1 {
			return first, nil
		}
		return second, nil
	}, func([]byte) (*config.Config, error) { t.Fatal("parse after changed fence"); return nil, nil }, verifiedApplyDouble(func(*config.Config) error { t.Fatal("apply after changed fence"); return nil }), &sync.Mutex{})
	if err == nil || !strings.Contains(err.Error(), "changed before runtime apply") || reads != 2 {
		t.Fatalf("err=%v reads=%d", err, reads)
	}
}
func TestApplySavedRuntimeDoesNotClaimApplyAfterFailureOrChangedReadback(t *testing.T) {
	cases := []struct {
		name     string
		applyErr error
	}{{"apply failure", errors.New("boom")}, {"changed readback", nil}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte("baseline")
			expected := fullDigest(raw)
			reads, applied := 0, 0
			err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{ExpectedRevision: expected}, func() bool { return false }, func() ([]byte, error) {
				reads++
				if tc.applyErr != nil || reads < 4 {
					return raw, nil
				}
				return []byte("changed"), nil
			}, func([]byte) (*config.Config, error) { return &config.Config{}, nil }, verifiedApplyDouble(func(*config.Config) error { applied++; return tc.applyErr }), &sync.Mutex{})
			if err == nil || applied != 1 {
				t.Fatalf("err=%v applied=%d", err, applied)
			}
			if tc.applyErr != nil && !strings.Contains(err.Error(), "runtime apply failed") {
				t.Fatalf("err=%v", err)
			}
			if tc.applyErr == nil && !strings.Contains(err.Error(), "changed during runtime apply") {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
func TestApplySavedRuntimeCancellationDoesNotApply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	applied := false
	err := applySavedRuntimeWith(ctx, SavedRuntimeApplyRequest{ExpectedRevision: strings.Repeat("a", 64)}, func() bool { return false }, func() ([]byte, error) { return []byte("canary"), nil }, func([]byte) (*config.Config, error) { return &config.Config{}, nil }, verifiedApplyDouble(func(*config.Config) error { applied = true; return nil }), &sync.Mutex{})
	if err == nil || applied {
		t.Fatalf("err=%v applied=%v", err, applied)
	}
}

func TestRuntimeUIDGuardRejectsEitherRootIdentity(t *testing.T) {
	for _, tc := range []struct {
		real, effective int
		root            bool
	}{{0, 100, true}, {100, 0, true}, {0, 0, true}, {100, 100, false}} {
		if got := runtimeUIDsAreRoot(tc.real, tc.effective); got != tc.root {
			t.Fatalf("real=%d effective=%d root=%v", tc.real, tc.effective, got)
		}
	}
}

// This concurrency test uses channels, a real shared mutex and parsing/apply
// doubles. Each apply must observe all four reads in one uninterrupted sequence.
func TestApplySavedRuntimeSerializesConcurrentRequests(t *testing.T) {
	raw := []byte("baseline")
	var serial sync.Mutex
	entered, release, secondStarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	results := make(chan error, 2)
	var orderMu sync.Mutex
	order := ""
	read := func(label string) func() ([]byte, error) {
		return func() ([]byte, error) { orderMu.Lock(); order += label; orderMu.Unlock(); return raw, nil }
	}
	go func() {
		results <- applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{fullDigest(raw)}, func() bool { return false }, read("1"), func([]byte) (*config.Config, error) { close(entered); <-release; return &config.Config{}, nil }, verifiedApplyDouble(func(*config.Config) error { return nil }), &serial)
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not enter parser")
	}
	go func() {
		close(secondStarted)
		results <- applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{fullDigest(raw)}, func() bool { return false }, read("2"), func([]byte) (*config.Config, error) { return &config.Config{}, nil }, verifiedApplyDouble(func(*config.Config) error { return nil }), &serial)
	}()
	<-secondStarted
	orderMu.Lock()
	during := order
	orderMu.Unlock()
	if during != "11" {
		t.Errorf("second request read during first parser: %q", during)
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("serialized requests stalled")
		}
	}
	orderMu.Lock()
	defer orderMu.Unlock()
	if order != "11112222" {
		t.Fatalf("interleaved read sequence %q", order)
	}
}

func TestApplySavedRuntimeFailureFencesWithDoubles(t *testing.T) {
	for _, tc := range []struct {
		name              string
		readErrAt         int
		parseErr          bool
		changeDuringParse bool
		cancelDuringParse bool
		cancelDuringApply bool
		wantApply         bool
		uncertain         bool
	}{
		{name: "initial read", readErrAt: 1}, {name: "second read", readErrAt: 2}, {name: "pre apply read", readErrAt: 3},
		{name: "post apply read", readErrAt: 4, wantApply: true, uncertain: true}, {name: "parse", parseErr: true},
		{name: "changed during parse", changeDuringParse: true}, {name: "cancel during parse", cancelDuringParse: true},
		{name: "cancel during apply", cancelDuringApply: true, wantApply: true, uncertain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := []byte("baseline")
			revision := fullDigest(raw)
			reads, applies := 0, 0
			err := applySavedRuntimeWith(ctx, SavedRuntimeApplyRequest{revision}, func() bool { return false }, func() ([]byte, error) {
				reads++
				if reads == tc.readErrAt {
					return nil, errors.New("private read canary")
				}
				return raw, nil
			}, func([]byte) (*config.Config, error) {
				if tc.parseErr {
					return nil, errors.New("private parse canary")
				}
				if tc.changeDuringParse {
					raw = []byte("changed")
				}
				if tc.cancelDuringParse {
					cancel()
				}
				return &config.Config{}, nil
			}, verifiedApplyDouble(func(*config.Config) error {
				applies++
				if tc.cancelDuringApply {
					cancel()
				}
				return nil
			}), &sync.Mutex{})
			if err == nil || (applies == 1) != tc.wantApply || errors.Is(err, ErrRuntimeUncertain) != tc.uncertain {
				t.Fatalf("err=%v applies=%d", err, applies)
			}
			if strings.Contains(err.Error(), "canary") {
				t.Fatal("private error leaked")
			}
		})
	}
}

// verifiedApplyDouble models the route's lock-held apply/observe contract. It
// never invokes a real parser, controller, listener or runtime constructor.
func verifiedApplyDouble(apply func(*config.Config) error) func(*config.Config, func() error) error {
	return func(cfg *config.Config, verify func() error) error {
		if err := apply(cfg); err != nil {
			return err
		}
		return verify()
	}
}

func TestApplySavedRuntimeObservesReceiptInsideApplyFence(t *testing.T) {
	raw := []byte("saved A")
	var routeFence sync.Mutex
	reads := 0
	live := ""
	err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{fullDigest(raw)}, func() bool { return false }, func() ([]byte, error) {
		reads++
		if reads == 4 {
			if routeFence.TryLock() {
				routeFence.Unlock()
				t.Error("final saved observation ran outside route-owned fence")
			}
			if live != "A" {
				t.Errorf("final observation mislabeled live %s", live)
			}
		}
		return raw, nil
	}, func([]byte) (*config.Config, error) { return &config.Config{}, nil }, func(_ *config.Config, verify func() error) error {
		routeFence.Lock()
		defer routeFence.Unlock()
		live = "A"
		return verify()
	}, &sync.Mutex{})
	if err != nil || reads != 4 {
		t.Fatalf("err=%v reads=%d", err, reads)
	}
}

func TestApplySavedRuntimeFailsClosedWithoutSuccessfulObservation(t *testing.T) {
	for _, behavior := range []string{"omitted", "ignored failure", "error after verification"} {
		t.Run(behavior, func(t *testing.T) {
			raw := []byte("saved A")
			reads := 0
			err := applySavedRuntimeWith(context.Background(), SavedRuntimeApplyRequest{fullDigest(raw)}, func() bool { return false }, func() ([]byte, error) {
				reads++
				if behavior == "ignored failure" && reads == 4 {
					return nil, errors.New("private canary")
				}
				return raw, nil
			}, func([]byte) (*config.Config, error) { return &config.Config{}, nil }, func(_ *config.Config, verify func() error) error {
				if behavior == "omitted" {
					return nil
				}
				_ = verify()
				if behavior == "error after verification" {
					return errors.New("private canary")
				}
				return nil
			}, &sync.Mutex{})
			if !errors.Is(err, ErrRuntimeUncertain) || strings.Contains(err.Error(), "canary") {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
