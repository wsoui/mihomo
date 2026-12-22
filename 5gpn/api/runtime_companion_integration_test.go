//go:build fivegpn_integration && linux

package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	corehttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/hub/route"
)

const companionInstallerPath = "/root/5gpn-writer-installer-20261221/install.sh"

func TestCompanionRuntimeAdapterAgainstAuthenticatedCoreLoopback(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash unavailable: %v", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatalf("curl unavailable: %v", err)
	}
	if filepath.Clean(curl) != "/usr/bin/curl" {
		t.Fatalf("unexpected curl executable %q", curl)
	}
	installer, err := os.ReadFile(companionInstallerPath)
	if err != nil {
		t.Fatalf("read companion adapter source: %v", err)
	}
	authWithInspection := extractShellFunction(t, string(installer), "mihomo_controller_curl_with_inspection")
	authenticated := extractShellFunction(t, string(installer), "mihomo_authenticated_controller_curl")
	runtimeAdapter := extractShellFunction(t, string(installer), "fivegpn_apply_saved_runtime")

	certPEM, certificate := integrationFixtureCertificate(t)
	temp := t.TempDir()
	caPath := filepath.Join(temp, "fixture-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	const secret = "fixture-only-bearer-secret-do-not-log"
	var behavior atomic.Int32
	var httpRequests, applyCalls atomic.Int32
	oldApply := writerApply
	t.Cleanup(func() { writerApply = oldApply })
	writerApply = func(_ context.Context, request SavedRuntimeApplyRequest) error {
		applyCalls.Add(1)
		if request.ExpectedRevision != strings.Repeat("a", 64) {
			return errors.New("fixture revision mismatch")
		}
		switch behavior.Load() {
		case 1:
			return errors.Join(ErrRuntimeUncertain, errors.New("fixture apply uncertainty"))
		case 2:
			return ErrRuntimeIdentity
		default:
			return nil
		}
	}
	actual := route.FixtureAuthenticatedRouterForIntegration(secret)
	handler := corehttp.HandlerFunc(func(w corehttp.ResponseWriter, r *corehttp.Request) { httpRequests.Add(1); actual.ServeHTTP(w, r) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, tlsConfigFixture(certificate))
	server := &corehttp.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second}
	go func() { _ = server.Serve(tlsListener) }()
	t.Cleanup(func() { _ = server.Close() })
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.Atoi(portText); err != nil {
		t.Fatal(err)
	}
	const revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	invoke := func(t *testing.T, testSecret string) (int, string) {
		t.Helper()
		httpRequests.Store(0)
		applyCalls.Store(0)
		script := companionFixtureShell(authWithInspection, authenticated, runtimeAdapter, caPath, "127.0.0.1:"+portText, testSecret, revision)
		code, output := runBoundedBash(t, bash, script, 8*time.Second)
		if strings.Contains(output, secret) {
			t.Fatal("fixture bearer secret leaked in subprocess output")
		}
		if strings.Contains(output, "fixture apply uncertainty") {
			t.Fatal("fixture runtime error leaked in subprocess output")
		}
		if httpRequests.Load() != 1 {
			t.Fatalf("adapter made %d HTTP requests, want exactly one", httpRequests.Load())
		}
		return code, output
	}

	t.Run("actual authenticated shell adapter bound success", func(t *testing.T) {
		behavior.Store(0)
		code, out := invoke(t, secret)
		if code != 0 {
			t.Fatalf("adapter exit=%d output=%q", code, out)
		}
		if applyCalls.Load() != 1 {
			t.Fatalf("apply fixture calls=%d, want 1", applyCalls.Load())
		}
	})
	t.Run("actual controller auth denies shell adapter bearer", func(t *testing.T) {
		behavior.Store(0)
		code, out := invoke(t, "wrong-fixture-credential")
		if code == 0 {
			t.Fatalf("unauthorized adapter unexpectedly succeeded: %q", out)
		}
		if applyCalls.Load() != 0 {
			t.Fatalf("auth denial reached apply fixture %d times", applyCalls.Load())
		}
	})
	t.Run("uncertain apply is one send and no replay", func(t *testing.T) {
		behavior.Store(1)
		code, out := invoke(t, secret)
		if code == 0 {
			t.Fatalf("uncertain adapter unexpectedly succeeded: %q", out)
		}
		if applyCalls.Load() != 1 {
			t.Fatalf("uncertain apply fixture calls=%d, want 1", applyCalls.Load())
		}
	})
	t.Run("pre-apply failure is one send and no replay", func(t *testing.T) {
		behavior.Store(2)
		code, out := invoke(t, secret)
		if code == 0 {
			t.Fatalf("failed apply adapter unexpectedly succeeded: %q", out)
		}
		if applyCalls.Load() != 1 {
			t.Fatalf("failure apply fixture calls=%d, want 1", applyCalls.Load())
		}
	})
	for _, tc := range []struct{ name, body string }{
		{name: "oversized", body: `{"expected_revision":"` + revision + `","padding":"` + strings.Repeat("x", 1200) + `"}`},
		{name: "malformed envelope", body: `{"expected_revision":"` + revision + `",`},
		{name: "unknown field", body: `{"expected_revision":"` + revision + `","path":"/tmp/canary"}`},
	} {
		t.Run("actual endpoint rejects "+tc.name, func(t *testing.T) {
			httpRequests.Store(0)
			applyCalls.Store(0)
			script := rawFixtureCurl(caPath, "127.0.0.1:"+portText, secret, tc.body)
			code, output := runBoundedBash(t, bash, script, 5*time.Second)
			if code != 0 {
				t.Fatalf("curl probe exit=%d response=%q", code, output)
			}
			if !strings.HasSuffix(strings.TrimSpace(output), "400") {
				t.Fatalf("rejected request response %q", output)
			}
			if httpRequests.Load() != 1 || applyCalls.Load() != 0 {
				t.Fatalf("requests=%d applies=%d", httpRequests.Load(), applyCalls.Load())
			}
		})
	}

}

func runBoundedBash(t *testing.T, bash, script string, limit time.Duration) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "LANG=C"}
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("bounded subprocess timed out: %v", ctx.Err())
	}
	return exitCode(err), output.String()
}

func extractShellFunction(t *testing.T, source, name string) string {
	t.Helper()
	marker := name + "() {"
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatalf("companion function %s absent", name)
	}
	end := strings.Index(source[start+len(marker):], "\n}")
	if end < 0 {
		t.Fatalf("companion function %s has no closing brace", name)
	}
	return source[start : start+len(marker)+end+2]
}

func companionFixtureShell(authWithInspection, authenticated, adapter, caPath, address, secret, revision string) string {
	return fmt.Sprintf(`set -euo pipefail
err() { printf 'adapter: %%s\n' "$*" >&2; }
mihomo_controller_inspection() { printf '{}'; }
mihomo_controller_inspection_field() { case "$2" in secret) printf '%%s' "$FIXTURE_SECRET";; external_controller_tls) printf '%%s' "$FIXTURE_ADDRESS";; certificate) printf '%%s' "$FIXTURE_CA";; *) return 1;; esac; }
is_valid_domain() { [[ "$1" == fixture.invalid ]]; }
derive_domains() { CONSOLE_DOMAIN=console.fixture.invalid; }
BASE_DOMAIN=fixture.invalid
FIXTURE_SECRET=%s
FIXTURE_ADDRESS=%s
FIXTURE_CA=%s
%s
%s
%s
fivegpn_apply_saved_runtime %s
`, shellQuote(secret), shellQuote(address), shellQuote(caPath), authWithInspection, authenticated, adapter, shellQuote(revision))
}

func rawFixtureCurl(caPath, address, secret, body string) string {
	return fmt.Sprintf(`set -euo pipefail
FIXTURE_CA=%s
FIXTURE_ADDRESS=%s
FIXTURE_SECRET=%s
exec {auth_fd}<<<"Authorization: Bearer $FIXTURE_SECRET"
curl --disable --cacert "$FIXTURE_CA" --connect-to "console.fixture.invalid:${FIXTURE_ADDRESS##*:}:127.0.0.1:${FIXTURE_ADDRESS##*:}" --silent --show-error --max-time 3 --connect-timeout 2 --max-filesize 4096 --request POST -H "@/proc/self/fd/${auth_fd}" -H 'Content-Type: application/json' --data-binary @- --write-out $'\n%%{http_code}' 'https://console.fixture.invalid:%s/5gpn/runtime/apply' <<'BODY'
%s
BODY
`, shellQuote(caPath), shellQuote(address), shellQuote(secret), strings.Split(address, ":")[1], body)
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func integrationFixtureCertificate(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "console.fixture.invalid"}, DNSNames: []string{"console.fixture.invalid"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, certificate
}

func tlsConfigFixture(certificate tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
}
