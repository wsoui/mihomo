package configvalidator

import (
	"bytes"
	"context"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Compare source types, not imported outbound types: tests must never acquire
// the runtime constructors or their init graph either. This catches new fields,
// changed required tags, nested pointer/slice/map types and transport schema drift.
func TestPinnedOptionSchemaSourceParity(t *testing.T) {
	type fields map[string]string
	load := func(dir string) map[string]fields {
		out := map[string]fields{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range f.Decls {
				g, ok := decl.(*ast.GenDecl)
				if !ok {
					continue
				}
				for _, spec := range g.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					fs := fields{}
					for _, field := range st.Fields.List {
						tag := ""
						if field.Tag != nil {
							tag, err = strconv.Unquote(field.Tag.Value)
							if err != nil {
								t.Fatal(err)
							}
						}
						if reflect.StructTag(tag).Get("proxy") == "-" {
							continue
						}
						var buf bytes.Buffer
						if err := format.Node(&buf, token.NewFileSet(), field.Type); err != nil {
							t.Fatal(err)
						}
						typ := strings.ReplaceAll(buf.String(), "C.DNSPrefer", "optionDNSPrefer")
						key := typ
						if len(field.Names) > 0 {
							key = field.Names[0].Name
						}
						fs[key] = typ + " `" + tag + "`"
					}
					out[ts.Name.Name] = fs
				}
			}
		}
		return out
	}
	runtime, mirrors := load("../../adapter/outbound"), load(".")
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		if !reflect.DeepEqual(runtime[typ.Name()], mirrors[typ.Name()]) || runtime[typ.Name()] == nil {
			t.Errorf("schema drift in %s: runtime=%v mirror=%v", typ.Name(), runtime[typ.Name()], mirrors[typ.Name()])
		}
		for i := 0; i < typ.NumField(); i++ {
			check(typ.Field(i).Type)
		}
	}
	for _, typ := range optionSchemaTypes() {
		check(typ)
	}
	check(reflect.TypeOf(SingMuxOption{}))
}

func optionNode(t *testing.T, raw string) *yaml.Node {
	t.Helper()
	doc, err := parse([]byte(raw), MaxNodeBytes)
	if err != nil {
		t.Fatal(err)
	}
	return doc.Content[0]
}

func TestEveryImportedProtocolHasIndependentSchema(t *testing.T) {
	for typ := range optionSchemaTypes() {
		t.Run(typ, func(t *testing.T) {
			opts := reflect.New(optionSchemaTypes()[typ]).Elem()
			mapping := map[string]any{"type": typ}
			var required func(reflect.Value)
			required = func(v reflect.Value) {
				for i := 0; i < v.NumField(); i++ {
					f, fv := v.Type().Field(i), v.Field(i)
					if f.Anonymous {
						required(fv)
						continue
					}
					tag := f.Tag.Get("proxy")
					if strings.Contains(tag, ",omitempty") || tag == "-" {
						continue
					}
					switch fv.Kind() {
					case reflect.String:
						mapping[tag] = "synthetic"
					case reflect.Int:
						mapping[tag] = 1
					default:
						t.Fatalf("new required type %s", fv.Type())
					}
				}
			}
			required(opts)
			var n yaml.Node
			if err := n.Encode(mapping); err != nil {
				t.Fatal(err)
			}
			if _, _, err := decodeOptions(&n); err != nil {
				t.Fatal(err)
			}
			delete(mapping, "server")
			if err := n.Encode(mapping); err != nil {
				t.Fatal(err)
			}
			if _, _, err := decodeOptions(&n); err == nil {
				t.Fatal("required server presence not checked")
			}
		})
	}
}

func TestWeakOptionAndOpaqueCompatibility(t *testing.T) {
	for _, tc := range []struct {
		extra string
		ok    bool
	}{
		{"tls: 1, udp: 0, routing-mark: '0x20', ip-version: IPv4", true},
		{"tls: 'true'", false}, {"port: nope", false},
		{"port: null, server: null, password: 123", true},
		{"headers: {X-Example: 123}", true}, {"headers: {X-Example: null}", false},
		{"ws-opts: [unknown, opaque]", true},
		{"smux: {enabled: false, max-streams: nope}", false},
		{"smux: {enabled: false, protocol: H2MUX}", false},
		{"smux: [opaque]", true},
	} {
		t.Run(tc.extra, func(t *testing.T) {
			// Override, not duplicate, any keys present in the test extension.
			base := "{name: dns, type: http, server: example.invalid, port: 443}"
			n := optionNode(t, base)
			extra := optionNode(t, "{"+tc.extra+"}")
			for i := 0; i < len(extra.Content); i += 2 {
				if old := field(n, extra.Content[i].Value); old != nil {
					*old = *extra.Content[i+1]
				} else {
					n.Content = append(n.Content, extra.Content[i], extra.Content[i+1])
				}
			}
			before, _ := encode(n)
			_, _, err := decodeOptions(n)
			after, _ := encode(n)
			if !bytes.Equal(before, after) {
				t.Fatal("decoding normalized opaque syntax")
			}
			if (err == nil) != tc.ok {
				t.Fatalf("option result %v, want accepted=%v", err, tc.ok)
			}
		})
	}
	ss := optionNode(t, "{name: dns, type: ss, server: example.invalid, port: 8388, cipher: aes-128-gcm, password: synthetic}")
	o, _, err := decodeOptions(ss)
	if err != nil || o.(*ShadowSocksOption).ProxyProtocol {
		t.Fatal("SS false default changed", err)
	}
}

func TestChangedOptionValidationIsBoundAndFailClosed(t *testing.T) {
	op := operationEnvelope{Kind: "nodes.update"}
	op.Payload.Name = "alpha"
	op.Payload.Node = []byte("{name: alpha, type: http, server: example.invalid, port: invalid-secret-value}")
	next := strings.Replace(semanticFixture, "{name: alpha, type: http, server: example.invalid, port: 443, password: synthetic, opaque: {keep: [true, null]}}", string(op.Payload.Node), 1)
	r := semanticRequest(t, semanticFixture, next, op)
	v, err := Validate(context.Background(), r)
	if err == nil || v.Approved || strings.Contains(err.Error(), "invalid-secret-value") {
		t.Fatalf("malformed option not privately rejected: %v", err)
	}
	if err.Error() != "invalid proxy option encoding" {
		t.Fatalf("did not reach option stage: %v", err)
	}
}

// Enumerate schemas in tests, not the production dependency graph.
func optionSchemaTypes() map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for _, typ := range []string{"ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2", "tuic", "shadowquic", "gost-relay", "ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel"} {
		out[typ] = reflect.TypeOf(optionSchema(typ)).Elem()
	}
	return out
}
