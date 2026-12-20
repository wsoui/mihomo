package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFallbackReadsTerminalMatch(t *testing.T) {
	path := writeFallbackConfig(t, []byte(`proxies:
  - name: sg.gs
    type: direct
rules:
  - MATCH,sg.gs
  - DOMAIN,example.com,DIRECT
  - MATCH,日本家宽
`))

	view, err := readFallbackView(path)
	if err != nil {
		t.Fatalf("readFallbackView() error = %v", err)
	}
	if view.Group != "日本家宽" {
		t.Fatalf("group = %q, want 日本家宽", view.Group)
	}
}

func TestFallbackUpdatesOnlyTerminalMatch(t *testing.T) {
	previous := isFallbackGroupAvailable
	isFallbackGroupAvailable = func(name string) bool { return name == "台湾家宽" }
	t.Cleanup(func() { isFallbackGroupAvailable = previous })

	path := writeFallbackConfig(t, []byte(`proxies:
  - name: 台湾家宽
    type: ss
rules:
  - DOMAIN,console.5gpn.wsoui.top,DIRECT
  - MATCH,sg.gs
  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
  - MATCH,日本家宽
`))
	view, err := readFallbackView(path)
	if err != nil {
		t.Fatalf("readFallbackView() error = %v", err)
	}

	next, err := setFallbackGroup(path, view.Revision, "台湾家宽")
	if err != nil {
		t.Fatalf("setFallbackGroup() error = %v", err)
	}
	if next.Group != "台湾家宽" {
		t.Fatalf("updated group = %q, want 台湾家宽", next.Group)
	}

	view, err = readFallbackView(path)
	if err != nil {
		t.Fatalf("readFallbackView() after update error = %v", err)
	}
	if view.Group != "台湾家宽" {
		t.Fatalf("group after update = %q, want 台湾家宽", view.Group)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !containsLine(text, "MATCH,sg.gs") {
		t.Fatalf("non-terminal MATCH was changed:\n%s", text)
	}
	if !containsLine(text, "IP-CIDR,10.0.0.0/8,REJECT,no-resolve") {
		t.Fatalf("guard rule was changed:\n%s", text)
	}
	if !containsLine(text, "MATCH,台湾家宽") {
		t.Fatalf("terminal MATCH was not updated:\n%s", text)
	}
	if _, err := os.Stat(path + ".5gpn-fallback.bak"); err != nil {
		t.Fatalf("backup was not written: %v", err)
	}
}

func TestFallbackRejectsStaleRevision(t *testing.T) {
	previous := isFallbackGroupAvailable
	isFallbackGroupAvailable = func(name string) bool { return true }
	t.Cleanup(func() { isFallbackGroupAvailable = previous })

	path := writeFallbackConfig(t, []byte("rules:\n  - MATCH,日本家宽\n"))
	_, err := setFallbackGroup(path, "stale", "sg.gs")
	if err == nil {
		t.Fatal("setFallbackGroup() error = nil, want conflict")
	}
	if _, ok := err.(*fallbackRevisionConflict); !ok {
		t.Fatalf("error = %T %v, want *fallbackRevisionConflict", err, err)
	}
}

func writeFallbackConfig(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func containsLine(text, line string) bool {
	for _, candidate := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == line || trimmed == "- "+line {
			return true
		}
	}
	return false
}
