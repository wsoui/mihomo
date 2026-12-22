package route

import (
	"errors"

	"github.com/metacubex/mihomo/component/updater"
	coreconfig "github.com/metacubex/mihomo/config"
)

// ApplySavedManagedConfig uses the existing controller/data-plane hot-apply
// lock and managed checks. A saved revision must not bypass controller, TLS,
// external-UI or named-listener reconciliation by calling the executor alone.
func ApplySavedManagedConfig(cfg *coreconfig.Config) error {
	return ApplySavedManagedConfigAndVerify(cfg, func() error { return nil })
}

// ApplySavedManagedConfigAndVerify keeps the route-owned runtime mutation fence
// through the final saved-receipt observation. Startup/SIGHUP ApplyConfig,
// legacy PUT applyHotConfig and PATCH lockConfigApply all use this same fence.
// verify is called synchronously, once, only after a successful apply and while
// the fence is held. It must be a bounded observation (for example, one limited
// fixed-file read), and must not call runtime mutation APIs or reacquire this
// fence. It must not retain work to perform after returning.
func ApplySavedManagedConfigAndVerify(cfg *coreconfig.Config, verify func() error) error {
	return applySavedManagedConfigWith(cfg, verify, applyHotConfigLocked)
}

func applySavedManagedConfigWith(cfg *coreconfig.Config, verify func() error, applyLocked func(*coreconfig.Config, bool) error) error {
	if !updater.ManagedDistribution() {
		return errors.New("saved runtime apply is available only in managed mode")
	}
	if verify == nil {
		return errors.New("saved runtime verification is unavailable")
	}
	return applyHotConfigWith(cfg, true, func(cfg *coreconfig.Config, force bool) error {
		if err := applyLocked(cfg, force); err != nil {
			return err
		}
		return verify()
	})
}
