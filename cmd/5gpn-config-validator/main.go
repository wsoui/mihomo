//go:build linux

// Fixed one-shot worker; no path, UID, command or environment RPC controls.
package main

import (
	"context"
	"os"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator"
)

// Release metadata must independently pin these values. Empty pins make the
// packaged worker refuse admission; no IPC field or environment variable can
// supply or override them.
var dialect string
var assetCatalogDigest string
var assetGeneration string

func main() {
	if dialect == "" || assetCatalogDigest == "" || assetGeneration == "" {
		os.Exit(78)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Bootstrap only fixed image assets before ServeOne connects or installs the
	// final post-connect filter. Failure has no structural-validation fallback.
	bootstrap, err := configvalidator.LoadFixedImageAssets(ctx, assetCatalogDigest, assetGeneration)
	if err != nil {
		os.Exit(78)
	}
	if err := configvalidator.ServeOneWithAssets(ctx, dialect, bootstrap); err != nil {
		os.Exit(1)
	}
}
