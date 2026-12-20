//go:build !windows

package api

import (
	"os"
	"syscall"
)

// Preserve the existing fork's best-effort ownership behavior. This is not a
// privilege bridge: host-mode root-owned YAML remains unwritable by the service.
func preserveFallbackOwnership(path string, info os.FileInfo) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(path, int(stat.Uid), int(stat.Gid))
	}
}
