//go:build linux

package configwriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These private failpoints model interruption at publication boundaries, not
// physical power-loss or a real filesystem's failed fsync. All paths are fixture
// paths; no installed control state or resources are touched.
func TestReleasePublicationInterruptionBoundaries(t *testing.T) {
	for _, point := range []string{"release.staged.fsynced", "release.before_rename", "release.renamed", "release.directory.fsynced", "release.published.readback"} {
		for _, cancellation := range []bool{false, true} {
			name := point + "/failure"
			if cancellation {
				name = point + "/cancellation"
			}
			t.Run(name, func(t *testing.T) {
				b, dir := diskBackend(t)
				c, path, initial := releaseFixture(t, b, dir)
				before, err := b.Read(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				p := publisherAcquires(t, c)
				t.Cleanup(p.Close)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				injected := errors.New("synthetic publication interruption")
				wantErr := injected
				if cancellation {
					wantErr = context.Canceled
				}
				called := false
				c.fs.failpoint = func(at string) error {
					if at != point {
						return nil
					}
					called = true
					if cancellation {
						cancel()
						return ctx.Err()
					}
					return injected
				}
				next := initial
				next.AssetGeneration = "interrupted-next"
				if err := p.Publish(ctx, next); !errors.Is(err, wantErr) || !called {
					t.Fatalf("interruption result: %v called=%v", err, called)
				}
				c.fs.failpoint = nil
				postRename := point != "release.staged.fsynced" && point != "release.before_rename"
				wantState := initial
				if postRename {
					wantState = next
				}
				wantRaw, _ := json.Marshal(wantState)
				gotRaw, err := os.ReadFile(filepath.Join(path, releaseStateName))
				if err != nil || !bytes.Equal(gotRaw, wantRaw) {
					t.Fatalf("state at boundary: %s err=%v", gotRaw, err)
				}
				config, err := os.ReadFile(filepath.Join(dir, configName))
				if err != nil || !bytes.Equal(config, before) {
					t.Fatal("metadata publication changed configuration bytes")
				}
				entries, err := os.ReadDir(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".release-") {
						t.Fatal("publication staging file leaked")
					}
				}
				// Publish never drops the caller's exclusive lease on error.
				publisherBlocked(t, c, "interrupted publication")
				if postRename && !errors.Is(p.lease.check(), ErrReleaseUnavailable) {
					t.Fatal("uncertain publisher silently adopted changed state")
				}
				p.Close()
				observed, readErr := b.Read(context.Background())
				if postRename {
					if !errors.Is(readErr, ErrReleaseUnavailable) {
						t.Fatalf("old broker adopted uncertain generation: %v", readErr)
					}
					if _, err := newReleaseControlAt(path, initial); !errors.Is(err, ErrReleaseUnavailable) {
						t.Fatalf("old startup pins accepted new metadata: %v", err)
					}
					// Offline reconciliation with matching independent pins can
					// observe the new metadata; no resources/provenance are certified.
					if _, err := newReleaseControlAt(path, next); err != nil {
						t.Fatalf("matching reconciled pins rejected: %v", err)
					}
				} else if readErr != nil || !bytes.Equal(observed, before) {
					t.Fatalf("pre-rename interruption changed old state: %v", readErr)
				}
			})
		}
	}
}
