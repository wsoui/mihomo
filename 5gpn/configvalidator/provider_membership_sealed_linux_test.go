//go:build linux && (amd64 || arm64)

package configvalidator

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

// Supplemental-filter execution only; deliberately not VerifySandbox/image/FD
// admission. All synthetic asset setup is before sealing. The post-seal work
// uses only the immutable bound name snapshots and pure configvalidator gates.
func TestSealedProviderMembership(t *testing.T) {
	if !staticWorker {
		t.Skip("requires CGO_ENABLED=0; no sealed execution claimed")
	}
	if os.Getenv("FIVEGPN_SEALED_PROVIDER_NAMES") == "1" {
		r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", "proxies: [static-z], use: [z-provider, p, p]")
		if err := sealWorker(); err != nil {
			os.Exit(80)
		}
		proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
		if err != nil || proof.CheckTransaction(context.Background(), r, pins) != nil {
			os.Exit(81)
		}
		var work groupMembershipWork
		got, supported, err := planGroupMembership(context.Background(), GroupCommonOption{Name: "g", Type: "select", Proxies: []string{"static-z"}, Use: []string{"z-provider", "p", "p"}}, providerMembershipCatalog(proof), &work)
		if err != nil || !supported || !reflect.DeepEqual(got, []string{"static-z", "tail", "z", "a", "z", "a"}) {
			os.Exit(82)
		}
		if v, err := ValidateWithAssets(context.Background(), r, snapshot, pins); err == nil || v.Approved {
			os.Exit(83)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		work = 0
		if _, _, err := planGroupMembership(ctx, GroupCommonOption{Type: "select", Use: []string{"p"}}, providerMembershipCatalog(proof), &work); err == nil {
			os.Exit(84)
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSealedProviderMembership$", "-test.count=1")
	cmd.Env = append(os.Environ(), "FIVEGPN_SEALED_PROVIDER_NAMES=1")
	// Exit status is the result; no candidate data or approval is emitted.
	if err := cmd.Run(); err != nil {
		t.Fatalf("sealed ordered-provider proof failed: %v", err)
	}
}
