package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/5gpn/configwriter"
)

func testInput() ([]byte, string, string) {
	raw := []byte("proxies: []\nopaque: {certificate: /root/canary, password: secret}\n")
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), strings.Repeat("b", 64)
}
func accepted(rev, core string) configwriter.ConfigCheck {
	return configwriter.ConfigCheck{Version: 1, Accepted: true, Revision: rev, CoreSHA256: core, Scope: "full", CompatibilityComplete: true}
}
func TestCheckerPreservesExactBytesAndBoundReceipt(t *testing.T) {
	raw, rev, core := testInput()
	var out bytes.Buffer
	calls := 0
	code := run(context.Background(), []string{"validate", "--revision", rev, "--core-sha256", core}, bytes.NewReader(raw), &out, 10001, 10001, func(ctx context.Context, r, c string, b []byte) (configwriter.ConfigCheck, error) {
		calls++
		if r != rev || c != core || !bytes.Equal(raw, b) {
			t.Fatal("unbound candidate")
		}
		return accepted(rev, core), nil
	})
	if code != 0 || calls != 1 || strings.Contains(out.String(), "secret") || !strings.Contains(out.String(), `"accepted":true`) {
		t.Fatalf("code=%d calls=%d out=%s", code, calls, out.String())
	}
}

type forbiddenReader struct{ t *testing.T }

func (r forbiddenReader) Read([]byte) (int, error) {
	r.t.Fatal("read input before identity or syntax rejection")
	return 0, io.EOF
}
func TestCheckerRejectsRootAndPathControlsBeforeInput(t *testing.T) {
	_, rev, core := testInput()
	for _, ids := range [][2]int{{0, 0}, {0, 10001}, {10001, 0}} {
		var out bytes.Buffer
		if run(context.Background(), []string{"validate", "--revision", rev, "--core-sha256", core}, forbiddenReader{t}, &out, ids[0], ids[1], func(context.Context, string, string, []byte) (configwriter.ConfigCheck, error) {
			t.Fatal("broker called as root")
			return configwriter.ConfigCheck{}, nil
		}) == 0 {
			t.Fatal("root accepted")
		}
	}
	for _, extra := range [][]string{{"--config", "/root/canary"}, {"--socket", "/tmp/chosen"}, {"extra"}} {
		var out bytes.Buffer
		args := append([]string{"validate", "--revision", rev, "--core-sha256", core}, extra...)
		if run(context.Background(), args, forbiddenReader{t}, &out, 10001, 10001, func(context.Context, string, string, []byte) (configwriter.ConfigCheck, error) {
			t.Fatal("bad flags reached broker")
			return configwriter.ConfigCheck{}, nil
		}) == 0 {
			t.Fatal("bad flags accepted")
		}
	}
}
func TestCheckerRejectsInconsistentStructuralAndMissingApproval(t *testing.T) {
	raw, rev, core := testInput()
	for _, kind := range []string{"structural", "incomplete", "revision", "core", "version", "denied", "unavailable"} {
		t.Run(kind, func(t *testing.T) {
			var out bytes.Buffer
			calls := 0
			code := run(context.Background(), []string{"validate", "--revision", rev, "--core-sha256", core}, bytes.NewReader(raw), &out, 10001, 10001, func(context.Context, string, string, []byte) (configwriter.ConfigCheck, error) {
				calls++
				v := accepted(rev, core)
				switch kind {
				case "structural":
					v.Scope = "structural"
				case "incomplete":
					v.CompatibilityComplete = false
				case "revision":
					v.Revision = strings.Repeat("c", 64)
				case "core":
					v.CoreSHA256 = strings.Repeat("c", 64)
				case "version":
					v.Version = 2
				case "denied":
					v.Accepted = false
				case "unavailable":
					return v, errors.New("private credential secret")
				}
				return v, nil
			})
			if code == 0 || calls != 1 || strings.Contains(out.String(), "secret") || strings.Contains(out.String(), `"accepted":true`) {
				t.Fatalf("unsafe result code=%d out=%s", code, out.String())
			}
		})
	}
}
func TestCheckerBoundsInputAndRejectsWrongDigestWithoutBroker(t *testing.T) {
	raw, rev, core := testInput()
	for _, input := range [][]byte{nil, []byte("wrong"), append(bytes.Repeat([]byte("x"), configwriter.MaxConfigBytes), 1)} {
		var out bytes.Buffer
		_ = raw
		if run(context.Background(), []string{"validate", "--revision", rev, "--core-sha256", core}, bytes.NewReader(input), &out, 10001, 10001, func(context.Context, string, string, []byte) (configwriter.ConfigCheck, error) {
			t.Fatal("invalid input reached broker")
			return configwriter.ConfigCheck{}, nil
		}) == 0 {
			t.Fatal("invalid input accepted")
		}
	}
}
