package configwriter

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Keep this layer auditable: an adapter/executor/provider constructor graph,
// file/path API or process/network dependency must not creep in unnoticed.
// go list -deps is also checked separately during verification.
func TestProductionImportBoundary(t *testing.T) {
	allowed := map[string]bool{
		"bytes": true, "context": true, "crypto/sha256": true, "encoding/hex": true,
		"encoding/json": true, "errors": true, "fmt": true, "io": true, "strings": true,
		"unicode": true, "unicode/utf8": true, "gopkg.in/yaml.v3": true,
		// Reviewed persistence dependencies: unix descriptor-relative filesystem
		// primitives only; never adapter/executor/config constructors.
		"crypto/rand": true, "os": true, "path/filepath": true,
		"encoding/binary": true, "github.com/mdlayher/netlink": true, "golang.org/x/time/rate": true, "net": true, "sync": true, "sync/atomic": true, "github.com/metacubex/mihomo/5gpn/configvalidator/wire": true,
		"github.com/metacubex/mihomo/5gpn/configvalidator": true,
		"sort": true, "time": true, "strconv": true, "golang.org/x/sys/unix": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil || !allowed[path] {
				t.Fatalf("unreviewed production import %s in %s", spec.Path.Value, name)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if fn, ok := call.Fun.(*ast.SelectorExpr); ok && fn.Sel.Name == "Decode" {
					// Only the yaml.Decoder syntax parser is permitted. No Node.Decode into
					// custom structs/maps may acquire runtime hooks in the root-facing path.
					id, ok := fn.X.(*ast.Ident)
					if !ok || id.Name != "dec" {
						t.Errorf("unreviewed Decode call in %s", name)
					}
				}
			}
			return true
		})
	}
}

func TestAmbiguousLayoutsAndMissingStructureBlocked(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(fixture, "proxies: [alpha, beta]", "proxies: beta", 1),
		strings.Replace(fixture, "name: Other", "name: Proxies", 1),
		strings.Replace(fixture, "name: Other", "name: alpha", 1),
		strings.Replace(fixture, "name: beta", "name: alpha", 1),
		strings.Replace(fixture, "type: select", "type: fallback", 1),
		"proxies: []\nproxy-groups: []\n",
		"proxy-groups: [{name: Proxies, type: select, proxies: []}]\n",
	} {
		rev, _ := Revisions([]byte(raw))
		if _, err := Prepare([]byte(raw), rev, Update{Name: "alpha", Node: []byte(replacement)}); err == nil {
			t.Fatal("accepted ambiguous/missing layout")
		}
	}
}

func TestBindingEachFieldAndOperation(t *testing.T) {
	p := prepare(t, Update{Name: "alpha", Node: []byte(replacement)})
	for _, field := range []string{"baseline", "candidate", "operation", "policy", "dialect"} {
		worker := workerFunc(func(_ context.Context, b Binding, _, _ []byte) (Verdict, error) {
			switch field {
			case "baseline":
				b.Baseline = "bad"
			case "candidate":
				b.Candidate = "bad"
			case "operation":
				b.Operation = "bad"
			case "policy":
				b.Policy = "bad"
			case "dialect":
				b.Dialect = "bad"
			}
			return Verdict{b, true}, nil
		})
		if err := p.Validate(context.Background(), worker, "synthetic-build"); !errors.Is(err, ErrInvalidVerdict) {
			t.Fatalf("accepted changed %s", field)
		}
	}
	a, _ := operationBytes(Import{Nodes: []byte(replacement)})
	b, _ := operationBytes(Update{Name: "alpha", Node: []byte(replacement)})
	if digest(a) == digest(b) {
		t.Fatal("operation kind not bound")
	}
}
