//go:build linux

package configvalidator

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

var ErrSandbox = errors.New("validator kernel sandbox prerequisites not met")

// VerifySandbox is an admission check, not an alternative to the packaged
// systemd mount/syscall policy. It runs before reading any candidate bytes.
func VerifySandbox() error {
	// Runs before fixed asset preload as well as before the reverse dial.
	if err := verifyInheritedFDs(); err != nil {
		return err
	}
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return ErrSandbox
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) > 1 {
		return ErrSandbox
	}
	if len(groups) == 1 && groups[0] != os.Getgid() {
		return ErrSandbox
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || nnp != 1 {
		return ErrSandbox
	}
	seccomp, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	if err != nil || seccomp != 2 {
		return ErrSandbox
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ErrSandbox
	}
	found := 0
	for _, line := range strings.Split(string(status), "\n") {
		for _, key := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"} {
			if strings.HasPrefix(line, key) {
				fields := strings.Fields(line)
				if len(fields) != 2 || strings.Trim(fields[1], "0") != "" {
					return ErrSandbox
				}
				found++
			}
		}
	}
	if found != 5 {
		return ErrSandbox
	}
	var fs unix.Statfs_t
	if unix.Statfs("/", &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return ErrSandbox
	}
	// Image marker is supplied only in the reviewed minimal read-only image.
	marker, err := os.ReadFile("/5gpn-validator-image-v1")
	if err != nil || string(marker) != "5gpn-validator-minimal-v1\n" {
		return ErrSandbox
	}
	return nil
}
