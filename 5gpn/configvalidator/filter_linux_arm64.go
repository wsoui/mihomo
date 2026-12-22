//go:build linux && arm64

package configvalidator

import "golang.org/x/sys/unix"

func runtimeFilterRules() []unix.SockFilter { return nil }
