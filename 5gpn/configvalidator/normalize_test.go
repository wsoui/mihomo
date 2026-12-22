package configvalidator

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"
)

func assertSimpleURIReferenceParity(t *testing.T) {
	t.Helper()
	load := func(path string) *ast.File {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	clause := func(f *ast.File) string {
		var result string
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CaseClause)
			if !ok || len(c.List) != 5 {
				return true
			}
			lit, ok := c.List[0].(*ast.BasicLit)
			if !ok || lit.Value != `"socks"` {
				return true
			}
			var buf bytes.Buffer
			if err := format.Node(&buf, token.NewFileSet(), c); err != nil {
				t.Fatal(err)
			}
			result = buf.String()
			return false
		})
		return result
	}
	runtime := clause(load("../../common/convert/converter.go"))
	reference := clause(load("normalize_reference_test.go"))
	reference = strings.ReplaceAll(reference, "referenceUniqueName(", "uniqueName(")
	reference = strings.ReplaceAll(reference, "referenceDecodeBase64(", "DecodeBase64(")
	if runtime == "" || runtime != reference {
		t.Fatal("simple URI reference drifted from pinned converter")
	}
}

func TestSimpleURINormalizationDifferential(t *testing.T) {
	for _, line := range []string{
		"http://user:pass@example.invalid:8080#dns",
		"https://example.invalid:443",
		"socks5h://user:p%40ss@[2001:db8::1]:1080#v6",
		"socks://" + base64.RawStdEncoding.EncodeToString([]byte("user:synthetic")) + "@example.invalid:1080#encoded",
		"http://user:one:two@example.invalid:8080#multi",
		"HTTPS://example.invalid:443#caps",
	} {
		t.Run(line, func(t *testing.T) {
			want := referenceSimpleURI(line)
			if len(want) != 1 {
				t.Fatal("bad reference fixture")
			}
			want[0]["proxy-protocol"] = false
			for _, raw := range [][]byte{[]byte(line), []byte(base64.StdEncoding.EncodeToString([]byte(line))), []byte(base64.RawStdEncoding.EncodeToString([]byte(line)))} {
				got, err := NormalizeSimpleURIImport(context.Background(), raw)
				if err != nil {
					t.Fatal(err)
				}
				doc, err := parse(got, MaxNodeBytes)
				if err != nil {
					t.Fatal(err)
				}
				seq := field(doc.Content[0], "proxies")
				var mapping map[string]any
				if len(seq.Content) != 1 || seq.Content[0].Decode(&mapping) != nil {
					t.Fatal("bad normalized result")
				}
				if !reflect.DeepEqual(mapping, want[0]) {
					t.Fatalf("different normalized values: got %#v want %#v", mapping, want[0])
				}
			}
		})
	}
	line := "http://example.invalid:8080#dns"
	encoded := base64.StdEncoding.EncodeToString([]byte(line))
	wrapped := "\xef\xbb\xbf\n" + encoded[:8] + " \n\t" + encoded[8:] + "\n"
	if _, err := NormalizeSimpleURIImport(context.Background(), []byte(wrapped)); err != nil {
		t.Fatal(err)
	}
}

func TestSimpleURINormalizerRejectsWholeInput(t *testing.T) {
	valid := "http://example.invalid:8080#dns"
	for _, raw := range []string{
		"", "%%%", "http://example.invalid", "ftp://example.invalid:21", "http://example.invalid:port",
		valid + "\nunsupported://example.invalid:80", valid + "\n" + valid,
		valid + "\nnot-a-uri", strings.Repeat("a", MaxNodeBytes+1),
		"http://example.invalid:80#DIRECT", "http://example.invalid:80#%00bad", "http://example.invalid:80#%FF",
	} {
		if out, err := NormalizeSimpleURIImport(context.Background(), []byte(raw)); err == nil || len(out) != 0 {
			t.Fatal("partial/invalid subscription accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NormalizeSimpleURIImport(ctx, []byte(valid)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored", err)
	}
}
