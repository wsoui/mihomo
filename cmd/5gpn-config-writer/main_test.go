//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDialectPinIsClosedAndBounded(t *testing.T) {
	for _, tc := range []struct {
		s  string
		ok bool
	}{{"", false}, {"v0.86-abcdef", true}, {"x", true}, {"../x", false}, {"x y", false}, {string(make([]byte, 129)), false}} {
		if validDialect(tc.s) != tc.ok {
			t.Fatalf("dialect %q", tc.s)
		}
	}
}
func TestCorePinIsLowercaseSHA256(t *testing.T) {
	for _, tc := range []struct {
		pin  string
		want bool
	}{
		{"", false}, {strings.Repeat("a", 64), true}, {strings.Repeat("A", 64), false}, {strings.Repeat("a", 63), false}, {strings.Repeat("a", 64) + "0", false},
	} {
		if got := validCoreSHA256(tc.pin); got != tc.want {
			t.Fatalf("Core pin validity %v want %v", got, tc.want)
		}
	}
}

func TestIdentityParserRejectsMissingOverlapAndBadDatabases(t *testing.T) {
	goodP := []byte("root:x:0:0:root:/root:/bin/sh\nfivegpn:x:991:991::/nonexistent:/usr/sbin/nologin\nfivegpn-validator:x:992:992::/nonexistent:/usr/sbin/nologin\n")
	goodG := []byte("root:x:0:\nfivegpn:x:991:\nfivegpn-validator:x:992:\n")
	if _, e := parseIdentities(goodP, goodG); e != nil {
		t.Fatal(e)
	}
	for _, p := range [][]byte{[]byte("badline\n"), []byte("root:x:0:0::/:/bin/sh\nroot2:x:0:0::/:/bin/sh\n"), []byte("root:x:0:0::/:/bin/sh\n")} {
		if _, e := parseIdentities(p, goodG); e == nil {
			t.Fatal("accepted invalid passwd")
		}
	}
	if _, e := parseIdentities(goodP, []byte("fivegpn:x:991:someone\n")); e == nil {
		t.Fatal("accepted malformed groups")
	}
	if _, e := parseIdentities(goodP, []byte("root:x:0:\nfivegpn:x:991:\nfivegpn-validator:x:992:other\n")); e == nil {
		t.Fatal("accepted validator supplementary member")
	}
}
func TestAccountDatabaseRejectsSymlinkAndWritable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned disposable account fixture required")
	}
	d := t.TempDir()
	p := filepath.Join(d, "passwd")
	if e := os.WriteFile(p, []byte("root:x:0:0::/:/bin/sh\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readDatabaseAt(p); e != nil {
		t.Fatal(e)
	}
	q := filepath.Join(d, "link")
	if e := os.Symlink(p, q); e != nil {
		t.Fatal(e)
	}
	if _, e := readDatabaseAt(q); e == nil {
		t.Fatal("followed passwd symlink")
	}
	if e := os.Chmod(p, 0666); e != nil {
		t.Fatal(e)
	}
	if _, e := readDatabaseAt(p); e == nil {
		t.Fatal("accepted writable account file")
	}
}
func TestRunFailsBeforeSideEffectsWhenUnpinned(t *testing.T) {
	old := dialect
	dialect = ""
	defer func() { dialect = old }()
	if e := run(context.Background()); e == nil {
		t.Fatal("unreviewed dialect admitted")
	}
}

func TestRunFailsBeforeSideEffectsWithoutCorePin(t *testing.T) {
	oldDialect, oldCore := dialect, coreSHA256
	dialect, coreSHA256 = "test-build", ""
	defer func() { dialect, coreSHA256 = oldDialect, oldCore }()
	if e := run(context.Background()); e == nil {
		t.Fatal("unreviewed runtime Core admitted")
	}
}
