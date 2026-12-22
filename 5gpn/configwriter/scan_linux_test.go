//go:build linux

package configwriter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupScanBudgetAndCancellation(t *testing.T) {
	for _, mode := range []string{"excess-unrelated", "cancel-during-scan"} {
		t.Run(mode, func(t *testing.T) {
			b, dir := diskBackend(t)
			count := maxBackupScanEntries + 1
			if mode == "cancel-during-scan" {
				count = backupScanBatch * 3
			}
			for i := 0; i < count; i++ {
				if e := os.WriteFile(filepath.Join(dir, fmt.Sprintf("unrelated-%04d", i)), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			batches := 0
			b.failpoint = func(stage string) error {
				if stage == "backups.scan" {
					batches++
					if mode == "cancel-during-scan" && batches == 2 {
						cancel()
					}
				}
				return nil
			}
			rev, _ := Revisions([]byte(fixture))
			r, e := b.Mutate(ctx, rev, Update{Name: "alpha", Node: []byte(replacement)})
			want := ErrBackupScanLimit
			if mode == "cancel-during-scan" {
				want = context.Canceled
			}
			if !errors.Is(e, want) || r.Save != NotSaved {
				t.Fatalf("%+v %v want %v", r, e, want)
			}
			if batches > maxBackupScanEntries/backupScanBatch+1 {
				t.Fatalf("unbounded scan %d", batches)
			}
			raw, e := os.ReadFile(filepath.Join(dir, configName))
			if e != nil || string(raw) != fixture {
				t.Fatal("scan failure changed config", e)
			}
			if _, e := os.Stat(filepath.Join(dir, "unrelated-0000")); e != nil {
				t.Fatal("unrelated entry removed", e)
			}
		})
	}
}
