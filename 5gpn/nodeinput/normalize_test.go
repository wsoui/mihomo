package nodeinput

import (
	"encoding/base64"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestNormalizePreservesOpaqueConfigAndDefaults(t *testing.T) {
	raw, names, err := Normalize([]byte("name: ' full '\ntype: http\nserver: host\nport: 80\npassword: authorized-secret\nprivate-key: /root/canary\nopaque:\n  nested: [1, true, text]\n"), true)
	if err != nil || len(names) != 1 || names[0] != "full" {
		t.Fatalf("%v %v", names, err)
	}
	for _, field := range []string{"password: authorized-secret", "private-key: /root/canary", "opaque:", "proxy-protocol: false"} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("lost %s: %s", field, raw)
		}
	}
}
func TestNormalizeAcceptsLegacyYAMLAndURIShapes(t *testing.T) {
	for _, input := range []string{
		"name: full\ntype: http\nserver: host\nport: 80\n",
		"- {name: full, type: http, server: host, port: 80}",
		"proxies: [{name: full, type: http, server: host, port: 80}]\nrules: [MATCH,REJECT]\nsecret: not-adopted\n",
		"http://user:password@host:80#full",
		base64.StdEncoding.EncodeToString([]byte("http://user:password@host:80#full")),
		"vless://uuid@host:443?security=tls&type=ws#full",
		"trojan://password@host:443#full",
	} {
		t.Run(input[:min(20, len(input))], func(t *testing.T) {
			raw, names, err := Normalize([]byte(input), false)
			if err != nil || len(names) != 1 || names[0] != "full" {
				t.Fatalf("%v %v", names, err)
			}
			if strings.Contains(string(raw), "not-adopted") || strings.Contains(string(raw), "rules:") {
				t.Fatal("adopted whole config")
			}
			var doc yaml.Node
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestNormalizeRejectsStructuralEscapeAndLegacyCrashCases(t *testing.T) {
	for _, input := range []string{
		"name: a\nname: b\ntype: http", "name: a\ntype: !custom http", "name: &n a\ntype: http", "name: a\ntype: http\nopaque: *n", "name: a\ntype: wireguard", "name: a\ntype: http\nsmux: {protocol: h2mux}", "name: a\ntype: http\n---\nname: b", "name: a\ntype: http\nopaque: {<<: {name: b}}", "- {name: a, type: http}\n- {name: a, type: http}", "vless://credential@#bad", "vless://credential@host:443?type=ws&ed=not-a-number", "http://host:80#a\nunsupported://must-not-partially-import", strings.Repeat("[", 40) + "a" + strings.Repeat("]", 40),
	} {
		if _, _, err := Normalize([]byte(input), false); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}
func TestNormalizeNoAdapterConfigOrExecutorDependencies(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/adapter", "/config\n", "/hub/executor", "/provider"} {
		if strings.Contains(string(raw), "github.com/metacubex/mihomo"+path) {
			t.Fatalf("normalizer reaches constructor package %s", path)
		}
	}
}
func TestMalformedVShareCannotReachCredentialLogger(t *testing.T) {
	if os.Getenv("NODEINPUT_LOG_CANARY") == "1" {
		for _, input := range []string{"vless://credential-canary@#bad", "vless://credential-canary@host:443?type=ws&ed=broken", "vmess://credential-canary@host:443?type=ws&ed=broken"} {
			_, _, _ = Normalize([]byte(input), false)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMalformedVShareCannotReachCredentialLogger$")
	cmd.Env = append(os.Environ(), "NODEINPUT_LOG_CANARY=1")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	if strings.Contains(string(raw), "credential-canary") {
		t.Fatalf("credential logged: %s", raw)
	}
}
func TestNormalizeIsNotSemanticApproval(t *testing.T) {
	if _, _, err := Normalize([]byte("name: opaque\ntype: future-dialect\nunknown: retained\n"), true); err != nil {
		t.Fatalf("structural normalization must defer semantics, not invent a whitelist: %v", err)
	}
}
