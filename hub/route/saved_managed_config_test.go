package route

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/updater"
	coreconfig "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
)

func TestSavedRuntimeExternalRouteSharesRealControllerAuthentication(t *testing.T) {
	previous := externalRouters
	t.Cleanup(func() { externalRouters = previous })
	// The endpoint body is a double; this tests the real router's credential
	// gate, not a replacement authentication middleware or a live apply.
	calls := 0
	externalRouters = []externalRouter{func(r chi.Router) {
		r.Post("/5gpn/runtime/apply", func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(http.StatusNoContent) })
	}}
	handler := router(false, "controller-secret", "", Cors{})
	for _, secret := range []string{"", "wrong"} {
		response := requestRoute(handler, http.MethodPost, "/5gpn/runtime/apply", secret)
		if response.Code != http.StatusUnauthorized || calls != 0 {
			t.Fatalf("status=%d calls=%d", response.Code, calls)
		}
	}
	response := requestRoute(handler, http.MethodPost, "/5gpn/runtime/apply", "controller-secret")
	if response.Code != http.StatusNoContent || calls != 1 {
		t.Fatalf("status=%d calls=%d", response.Code, calls)
	}
}

func TestSavedManagedConfigRejectsOrdinaryModeBeforeApply(t *testing.T) {
	old := updater.ManagedDistribution()
	t.Cleanup(func() { updater.SetManagedDistribution(old) })
	updater.SetManagedDistribution(false)
	// A nil candidate proves the ordinary-mode guard runs before parsing fields
	// or applying a controller/listener configuration.
	if err := ApplySavedManagedConfig(nil); err == nil {
		t.Fatal("ordinary mode accepted saved managed apply")
	}
}

// A legacy apply does not write the saved file. Reading A from disk after
// releasing the route fence would therefore incorrectly label live B as A.
// TryLock provides a deterministic exclusion observation; no sleep/scheduler
// assumption or real parser/controller/executor is involved.
func TestSavedManagedConfigFenceExcludesLegacyMutationThroughReceipt(t *testing.T) {
	for _, legacy := range []string{"PUT", "PATCH"} {
		t.Run(legacy, func(t *testing.T) {
			old := updater.ManagedDistribution()
			updater.SetManagedDistribution(true)
			t.Cleanup(func() { updater.SetManagedDistribution(old) })

			live, disk := "", "A"
			var order []string
			attempted := make(chan bool, 1)
			done := make(chan error, 1)
			started := false
			err := applySavedManagedConfigWith(nil, func() error {
				started = true
				go func() {
					// If this succeeds, reproduce the old wrong receipt exactly:
					// mutate live B while saved disk still contains A.
					if configApplyMu.TryLock() {
						live = "B"
						order = append(order, "legacy B")
						configApplyMu.Unlock()
						attempted <- false
						done <- nil
						return
					}
					attempted <- true
					mutate := func(*coreconfig.Config, bool) error {
						live = "B"
						order = append(order, "legacy B")
						return nil
					}
					if legacy == "PUT" {
						done <- applyHotConfigWith(nil, false, mutate)
					} else {
						unlock := lockConfigApply()
						err := mutate(nil, false)
						unlock()
						done <- err
					}
				}()
				select {
				case excluded := <-attempted:
					if !excluded || live != disk {
						return fmt.Errorf("false saved receipt: live=%s disk=%s excluded=%v", live, disk, excluded)
					}
				case <-time.After(3 * time.Second):
					return errors.New("legacy sequencing double stalled")
				}
				order = append(order, "observe A")
				return nil
			}, func(*coreconfig.Config, bool) error {
				live = "A"
				order = append(order, "apply A")
				return nil
			})
			if started {
				select {
				case legacyErr := <-done:
					if legacyErr != nil {
						t.Error(legacyErr)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("route fence was not released after observation")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(order, ","); got != "apply A,observe A,legacy B" || live != "B" || disk != "A" {
				t.Fatalf("order=%v live=%s disk=%s", order, live, disk)
			}
		})
	}
}

func TestSavedManagedConfigVerificationContractWithDoubles(t *testing.T) {
	old := updater.ManagedDistribution()
	t.Cleanup(func() { updater.SetManagedDistribution(old) })
	for _, tc := range []struct {
		name                                          string
		managed, missingVerify, failApply, failVerify bool
		wantApply, wantVerify                         int
	}{
		{name: "ordinary", wantApply: 0},
		{name: "missing observation", managed: true, missingVerify: true},
		{name: "failed apply", managed: true, failApply: true, wantApply: 1},
		{name: "failed observation", managed: true, failVerify: true, wantApply: 1, wantVerify: 1},
		{name: "success", managed: true, wantApply: 1, wantVerify: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updater.SetManagedDistribution(tc.managed)
			applies, verifies := 0, 0
			canary := errors.New("observation failure")
			verify := func() error {
				verifies++
				if configApplyMu.TryLock() {
					configApplyMu.Unlock()
					t.Error("observation ran outside the route fence")
				}
				if tc.failVerify {
					return canary
				}
				return nil
			}
			if tc.missingVerify {
				verify = nil
			}
			err := applySavedManagedConfigWith(nil, verify, func(_ *coreconfig.Config, force bool) error {
				applies++
				if !force {
					t.Error("saved apply must force executor reconciliation")
				}
				if tc.failApply {
					return errors.New("apply failure")
				}
				return nil
			})
			if applies != tc.wantApply || verifies != tc.wantVerify || (err == nil) != (tc.name == "success") {
				t.Fatalf("err=%v applies=%d verifies=%d", err, applies, verifies)
			}
			if tc.failVerify && !errors.Is(err, canary) {
				t.Fatalf("lost observation error: %v", err)
			}
			if !configApplyMu.TryLock() {
				t.Fatal("route fence leaked")
			}
			configApplyMu.Unlock()
		})
	}
}

func TestSavedManagedConfigMissingLiveNamedProjectionStillRejectsBeforeConstructors(t *testing.T) {
	old := updater.ManagedDistribution()
	updater.SetManagedDistribution(true)
	previous := managedNamedListenerProjection
	managedNamedListenerProjection = nil
	t.Cleanup(func() { updater.SetManagedDistribution(old); managedNamedListenerProjection = previous })
	// Empty typed data only. A missing live projection rejects before the
	// controller/TLS or executor constructors can be reached.
	err := ApplySavedManagedConfigAndVerify(&coreconfig.Config{}, func() error {
		t.Fatal("verification ran after a rejected apply")
		return nil
	})
	if !errors.Is(err, ErrNamedListenersRestartRequired) {
		t.Fatalf("err=%v", err)
	}
}

func TestSavedManagedConfigControllerGuardStillRejectsBeforeConstructors(t *testing.T) {
	old := updater.ManagedDistribution()
	updater.SetManagedDistribution(true)
	previous := managedNamedListenerProjection
	empty := listener.ProjectInboundListeners(nil)
	managedNamedListenerProjection = &empty
	t.Cleanup(func() { updater.SetManagedDistribution(old); managedNamedListenerProjection = previous })
	// This typed candidate has no secret and is rejected by controller field
	// validation, before credential/TLS loading or executor construction.
	cfg := &coreconfig.Config{General: &coreconfig.General{}, Controller: &coreconfig.Controller{}, TLS: &coreconfig.TLS{}}
	err := ApplySavedManagedConfigAndVerify(cfg, func() error {
		t.Fatal("verification ran after controller rejection")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "non-empty controller secret") {
		t.Fatalf("err=%v", err)
	}
}
