//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func publisherBlocked(t *testing.T, c *releaseControl, operation string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	p, err := c.publication(ctx)
	if p != nil {
		p.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("publisher entered while %s held release lease: %v", operation, err)
	}
}
func publisherAcquires(t *testing.T, c *releaseControl) *ReleasePublication {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	p, err := c.publication(ctx)
	if err != nil {
		t.Fatalf("publisher did not acquire after operation ended: %v", err)
	}
	return p
}
func mutateGeneration(t *testing.T, p *ReleasePublication, state ReleaseState, generation string) {
	t.Helper()
	state.AssetGeneration = generation
	if err := p.Publish(context.Background(), state); err != nil {
		p.Close()
		t.Fatal(err)
	}
	p.Close()
}

func TestReleasePublisherExcludesRealReadUntilCancellation(t *testing.T) {
	b, dir := diskBackend(t)
	c, _, state := releaseFixture(t, b, dir)
	dirfd, err := b.openDirectory()
	if err != nil {
		t.Fatal(err)
	}
	configLock, err := b.acquire(context.Background(), dirfd)
	if err != nil {
		unix.Close(dirfd)
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { unix.Close(configLock); unix.Close(dirfd) })
	started, done := make(chan struct{}), make(chan error, 1)
	go func() { close(started); _, err := b.Read(ctx); done <- err }()
	<-started
	deadline := time.Now().Add(time.Second)
	for {
		probe, cancelProbe := context.WithTimeout(context.Background(), 10*time.Millisecond)
		p, probeErr := c.publication(probe)
		cancelProbe()
		if p != nil {
			p.Close()
		} else if errors.Is(probeErr, context.DeadlineExceeded) {
			break
		} else {
			t.Fatalf("release probe: %v", probeErr)
		}
		if time.Now().After(deadline) {
			t.Fatal("Read did not acquire shared release lease")
		}
		time.Sleep(time.Millisecond)
	}
	publisherBlocked(t, c, "Read")
	cancel()
	select {
	case err = <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not unwind after cancellation")
	}
	unix.Close(configLock)
	unix.Close(dirfd)
	p := publisherAcquires(t, c)
	mutateGeneration(t, p, state, "read-cancelled")
}

func TestReleasePublisherExcludesRealPreviewUntilCancellation(t *testing.T) {
	b, dir := diskBackend(t)
	c, _, state := releaseFixture(t, b, dir)
	entered, release := make(chan struct{}), make(chan struct{})
	b.validator = workerFunc(func(ctx context.Context, binding Binding, old, next []byte) (Verdict, error) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		select {
		case <-release:
			return Verdict{Binding: binding, Approved: true}, nil
		case <-ctx.Done():
			return Verdict{}, ctx.Err()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	revision, _ := Revisions([]byte(fixture))
	go func() {
		_, err := b.previewImport(ctx, revision, []byte("proxies:\n  - {name: gamma, type: http, server: example.invalid, port: 80}\n"))
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("preview validator was not reached")
	}
	publisherBlocked(t, c, "preview validation")
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled preview succeeded")
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("preview did not unwind")
	}
	p := publisherAcquires(t, c)
	mutateGeneration(t, p, state, "preview-cancelled")
}

type lifecycleCheckWorker struct{ entered chan struct{} }

func (w *lifecycleCheckWorker) Validate(context.Context, Binding, []byte, []byte, []byte) (Verdict, error) {
	return Verdict{}, ErrInvalidVerdict
}
func (w *lifecycleCheckWorker) ValidateConfig(ctx context.Context, b Binding, candidate, operation []byte) (Verdict, error) {
	close(w.entered)
	<-ctx.Done()
	return Verdict{}, ctx.Err()
}
func TestReleasePublisherExcludesRealCheckUntilCancellation(t *testing.T) {
	b, dir := diskBackend(t)
	c, _, state := releaseFixture(t, b, dir)
	b.coreSHA256 = strings.Repeat("b", 64)
	worker := &lifecycleCheckWorker{entered: make(chan struct{})}
	b.validator = worker
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	candidate := []byte(fixture)
	revision := digest(candidate)
	go func() { _, err := b.checkConfig(ctx, revision, b.coreSHA256, candidate); done <- err }()
	select {
	case <-worker.entered:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("config check validator was not reached")
	}
	publisherBlocked(t, c, "config check validation")
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled check succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("check did not unwind")
	}
	p := publisherAcquires(t, c)
	mutateGeneration(t, p, state, "check-cancelled")
}

func TestReleasePublisherCancellationAndDurableGenerationChange(t *testing.T) {
	b, dir := diskBackend(t)
	c, _, state := releaseFixture(t, b, dir)
	before, err := b.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := publisherAcquires(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	next := state
	next.AssetGeneration = "pre-cancel"
	if err = p.Publish(ctx, next); !errors.Is(err, context.Canceled) {
		p.Close()
		t.Fatalf("pre-publication cancellation: %v", err)
	}
	p.Close()
	after, err := b.Read(context.Background())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("pre-publication cancellation changed config")
	}
	p = publisherAcquires(t, c)
	mutateGeneration(t, p, state, "durable-next-generation")
	if _, err = b.Read(context.Background()); !errors.Is(err, ErrReleaseUnavailable) {
		t.Fatalf("old broker adopted published generation: %v", err)
	}
}
