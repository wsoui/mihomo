//go:build linux && amd64

package configvalidator

import "golang.org/x/sys/unix"

// Pure-Go amd64 clone initializes TLS with CLONE_SETTLS; no arch_prctl
// operation is needed after the worker is sealed.
func runtimeFilterRules() []unix.SockFilter { return nil }
