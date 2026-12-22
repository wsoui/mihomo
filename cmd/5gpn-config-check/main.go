// 5gpn-config-check is a read-only frontend to the fixed authenticated broker.
// It never parses YAML, selects files/endpoints, applies, saves or retries.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"time"

	"github.com/metacubex/mihomo/5gpn/configwriter"
)

type checker func(context.Context, string, string, []byte) (configwriter.ConfigCheck, error)

func run(ctx context.Context, args []string, in io.Reader, out io.Writer, realUID, effectiveUID int, check checker) int {
	reject := func() int {
		_ = json.NewEncoder(out).Encode(struct {
			Version  int    `json:"version"`
			Accepted bool   `json:"accepted"`
			Error    string `json:"error"`
		}{1, false, "independent full configuration validation unavailable or rejected"})
		return 1
	}
	if realUID == 0 || effectiveUID == 0 || check == nil || len(args) == 0 || args[0] != "validate" {
		return reject()
	}
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	revision := flags.String("revision", "", "exact candidate SHA-256")
	core := flags.String("core-sha256", "", "independently pinned runtime Core SHA-256")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || !validDigest(*revision) || !validDigest(*core) {
		return reject()
	}
	raw, err := io.ReadAll(io.LimitReader(in, configwriter.MaxConfigBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > configwriter.MaxConfigBytes {
		return reject()
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != *revision {
		return reject()
	}
	if ctx.Err() != nil {
		return reject()
	}
	receipt, err := check(ctx, *revision, *core, raw)
	if err != nil || ctx.Err() != nil || receipt.Version != 1 || !receipt.Accepted || receipt.Revision != *revision || receipt.CoreSHA256 != *core || receipt.Scope != "full" || !receipt.CompatibilityComplete {
		return reject()
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		return 1
	}
	return 0
}
func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Getuid(), os.Geteuid(), configwriter.CheckConfigViaBroker))
}
