//go:build windows

package api

import "os"

func preserveFallbackOwnership(string, os.FileInfo) {}
