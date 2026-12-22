//go:build linux && (amd64 || arm64)

package configvalidator

import (
	"context"
	"encoding/json"
	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPostConnectFilter(t *testing.T) {
	if !staticWorker {
		if err := sealWorker(); err != ErrSandbox {
			t.Fatal("cgo worker admitted")
		}
		t.Skip("sealed worker requires CGO_ENABLED=0; cgo admission rejection verified")
	}
	if mode := os.Getenv("FIVEGPN_FILTER_HELPER"); mode != "" {
		// This disposable subprocess installs only the supplemental syscall filter,
		// NOT the production mount/credential sandbox. Never seal the test runner.
		runtime.GOMAXPROCS(4)
		// Synthetic fixture generation is test setup, never worker behavior.
		// The actual library parsing below happens after new opens are denied.
		var certificate, privateKey string
		var assetRequest Request
		var assetSnapshot *AssetSnapshot
		var assetExpected CatalogExpectation
		if mode == "runtime" {
			certificate, privateKey = syntheticPair(t)
			var manifest AssetManifest
			var blobs map[string][]byte
			assetRequest, manifest, blobs, assetExpected = assetFixture(t)
			assetSnapshot = loadAssets(t, manifest, blobs)
		}
		if sealWorker() != nil {
			os.Exit(90)
		}
		switch mode {
		case "open":
			unix.Open("/dev/null", unix.O_RDONLY, 0)
		case "write-open":
			unix.Open("/definitely-not-created-5gpn", unix.O_CREAT|unix.O_WRONLY, 0600)
		case "inet":
			unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		case "unix":
			unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		case "exec":
			unix.Exec("/bin/true", []string{"true"}, []string{})
		case "fork":
			unix.RawSyscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0)
		case "credentials":
			unix.Setuid(os.Geteuid())
		case "other-thread":
			go func() { runtime.LockOSThread(); unix.Open("/dev/null", unix.O_RDONLY, 0) }()
			time.Sleep(time.Second)
		case "runtime":
			proof, err := VerifyAssetEvidence(context.Background(), assetRequest, assetSnapshot, assetExpected)
			if err != nil || proof.CheckTransaction(context.Background(), assetRequest, assetExpected) != nil {
				os.Exit(98)
			}
			if v, err := ValidateWithAssets(context.Background(), assetRequest, assetSnapshot, assetExpected); err == nil || v.Approved {
				os.Exit(89)
			}
			var wg sync.WaitGroup
			for i := 0; i < 12; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					time.Sleep(10 * time.Millisecond)
					b := make([]byte, 1<<20)
					b[len(b)-1] = 1
					runtime.KeepAlive(b)
				}()
			}
			wg.Wait()
			runtime.GC()
			raw := []byte("proxies: [{name: alpha, type: http}]\n")
			if checkTree(raw) != nil {
				os.Exit(91)
			}
			if _, err := json.Marshal(struct{ Payload string }{"bounded response"}); err != nil {
				os.Exit(92)
			}
			// Pure regex compilation and nested reference traversal must remain
			// usable after all new opens/sockets/exec are forbidden.
			rules := strings.Replace(semanticFixture, "MATCH,alpha,no-resolve", "AND,((DOMAIN-REGEX,(?<=example)invalid),(NETWORK,TCP)),alpha", 1)
			if err := checkReferences(context.Background(), []byte(rules)); err != nil {
				os.Exit(93)
			}
			ruleProviderDoc, rpErr := parse([]byte("rule-providers: {inline: {type: inline, behavior: domain, payload: [example.invalid, '*.example.net']}}"), MaxConfigBytes)
			if rpErr != nil || checkRuleProviderOptions(context.Background(), ruleProviderDoc.Content[0], nil) != nil {
				os.Exit(87)
			}
			if checkRuleProviderText(context.Background(), "classical", "text", []byte("AND,((DOMAIN,EXAMPLE.INVALID),(IP-CIDR,192.0.2.7/24,src))\nDOMAIN-REGEX,(?<=example)invalid\n")) != nil {
				os.Exit(86)
			}
			if checkRuleProviderText(context.Background(), "classical", "yaml", []byte("rules:\n  - 'AND,((DOMAIN,example.invalid),(NETWORK,TCP))'\n")) != nil {
				os.Exit(85)
			}
			groupDoc, groupErr := parse([]byte("groups: [{name: pure, type: load-balance, strategy: sticky-sessions, expected-status: '200/400-499', filter: '(?=alpha)alpha', exclude-filter: 'bad.*'}]"), MaxConfigBytes)
			if groupErr != nil || checkGroupOptions(context.Background(), field(groupDoc.Content[0], "groups")) != nil {
				os.Exit(88)
			}
			if _, err := NormalizeSimpleURIImport(context.Background(), []byte("https://user:synthetic@example.invalid:443#dns")); err != nil {
				os.Exit(94)
			}
			if assets, err := checkCredentialOptions(context.Background(), &HttpOption{TLS: true, Certificate: certificate, PrivateKey: privateKey}); err != nil || len(assets) != 0 {
				os.Exit(95)
			}
			if assets, err := checkCredentialOptions(context.Background(), &SshOption{PrivateKey: privateKey}); err != nil || len(assets) != 0 {
				os.Exit(96)
			}
			if assets, err := checkCredentialOptions(context.Background(), &HttpOption{TLS: true, Certificate: "/never-open/cert", PrivateKey: "/never-open/key"}); err != nil || len(assets) != 2 {
				os.Exit(97)
			}
			os.Exit(0)
		}
		os.Exit(99) // Every prohibited call must kill rather than return errno.
	}
	for _, mode := range []string{"runtime", "open", "write-open", "inet", "unix", "exec", "fork", "credentials", "other-thread"} {
		t.Run(mode, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "-test.run=^TestPostConnectFilter$")
			cmd.Stderr = os.Stderr
			cmd.Env = append(os.Environ(), "FIVEGPN_FILTER_HELPER="+mode)
			err = cmd.Run()
			if mode == "runtime" {
				if err != nil {
					t.Fatalf("Go runtime denied: %v", err)
				}
				return
			}
			status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGSYS {
				t.Fatalf("%s not killed by syscall gate: %v %v", mode, status, err)
			}
		})
	}
}

// This proves supplemental-filter compatibility, not VerifySandbox admission.
func TestSealedRealTransport(t *testing.T) {
	if !staticWorker {
		t.Skip("requires static worker")
	}
	if os.Getenv("FIVEGPN_SEALED_TRANSPORT") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		err := serveOne(ctx, os.Getenv("FIVEGPN_TEST_SOCKET"), "test-build", uint32(os.Geteuid()), true)
		cancel()
		if os.Getenv("FIVEGPN_SEALED_MODE") == "valid" && err != nil {
			os.Exit(93)
		}
		if os.Getenv("FIVEGPN_SEALED_MODE") != "valid" && err == nil {
			os.Exit(94)
		}
		os.Exit(0)
	}
	for _, mode := range []string{"valid", "malformed", "stalled"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ln.SetDeadline(time.Now().Add(3 * time.Second))
			exe, _ := os.Executable()
			cmd := exec.Command(exe, "-test.run=^TestSealedRealTransport$")
			cmd.Env = append(os.Environ(), "FIVEGPN_SEALED_TRANSPORT=1", "FIVEGPN_SEALED_MODE="+mode, "FIVEGPN_TEST_SOCKET="+path)
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			conn, err := ln.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(time.Second))
			switch mode {
			case "valid":
				raw := []byte("proxies: [{name: alpha, type: http}]\n")
				op := []byte(`{"Kind":"fallback.set"}`)
				req := Request{Baseline: raw, Candidate: raw, Operation: op, Binding: Binding{Baseline: digest(raw), Candidate: digest(raw), Operation: digest(op), Policy: Policy, Dialect: "test-build"}}
				if err = wire.Write(conn, req, InternalFrame); err != nil {
					t.Fatal(err)
				}
				conn.CloseWrite()
				var reply response
				if err = wire.Read(conn, &reply, VerdictFrame); err != nil {
					t.Fatal(err)
				}
				if reply.Error == "" || reply.Verdict.Approved {
					t.Fatal("incomplete semantic worker approved")
				}
			case "malformed":
				conn.Write([]byte{0, 0, 0, 1, '{'})
				conn.CloseWrite()
			case "stalled":
			}
			if err = cmd.Wait(); err != nil {
				t.Fatalf("sealed %s: %v", mode, err)
			}
		})
	}
}
