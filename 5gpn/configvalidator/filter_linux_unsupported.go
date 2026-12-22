//go:build linux && !amd64 && !arm64

package configvalidator

// No unreviewed architecture-specific syscall ABI is accepted.
func sealWorker() error { return ErrSandbox }
