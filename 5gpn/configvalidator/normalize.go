package configvalidator

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// NormalizeSimpleURIImport implements the pinned importer's HTTP(S)/SOCKS
// share-link and standard-base64 subscription behavior without its adapter,
// logger, random-header or networking dependency graph. Other URI protocols
// deliberately fail instead of partially converting a subscription.
//
// The result is normalized planner input, NOT a verdict or independent proof
// of raw-input binding. The current transaction binds normalized operation
// bytes only; callers must not claim provenance/approval for the original URI.
func NormalizeSimpleURIImport(ctx context.Context, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxNodeBytes {
		return nil, errors.New("invalid URI import size")
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid URI import UTF-8")
	}
	text := strings.TrimSpace(string(raw))
	if !strings.Contains(text, "://") {
		compact := strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, text)
		var decoded []byte
		var err error
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			decoded, err = enc.DecodeString(compact)
			if err == nil {
				break
			}
		}
		if err != nil || len(decoded) == 0 || len(decoded) > MaxNodeBytes || !utf8.Valid(decoded) {
			return nil, errors.New("invalid base64 subscription")
		}
		text = strings.TrimSpace(string(decoded))
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	names := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		if len(seq.Content) >= MaxStaticNodes {
			return nil, errors.New("too many imported nodes")
		}
		u, err := url.Parse(line)
		if err != nil || u.Hostname() == "" || u.Port() == "" {
			return nil, errors.New("invalid proxy URI endpoint")
		}
		typ := ""
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https":
			typ = "http"
		case "socks", "socks5", "socks5h":
			typ = "socks5"
		default:
			return nil, errors.New("URI protocol not implemented by pure normalizer")
		}
		name := u.Fragment
		if name == "" {
			name = u.Hostname() + ":" + u.Port()
		}
		if !nameOK(name) || reservedName(name) || names[name] {
			return nil, errors.New("invalid or duplicate imported node name")
		}
		names[name] = true
		// Preserve historical credential conversion exactly: User.String is
		// escaped, only standard base64 is tried, and multiple ':' separators
		// leave password empty. Do not silently improve/change stored secrets.
		user, pass := "", ""
		if credential := u.User.String(); credential != "" {
			decoded := []byte(credential)
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.StdEncoding} {
				if b, e := enc.DecodeString(credential); e == nil {
					decoded = b
					break
				}
			}
			parts := strings.Split(string(decoded), ":")
			user = parts[0]
			if len(parts) == 2 {
				pass = parts[1]
			}
		}
		mapping := map[string]any{"name": name, "type": typ, "server": u.Hostname(), "port": u.Port(), "username": user, "password": pass, "skip-cert-verify": true, "proxy-protocol": false}
		if scheme == "https" {
			mapping["tls"] = true
		}
		var node yaml.Node
		if node.Encode(mapping) != nil {
			return nil, errors.New("cannot encode normalized proxy")
		}
		if err := checkChangedOptions(ctx, []*yaml.Node{&node}); err != nil {
			return nil, err
		}
		seq.Content = append(seq.Content, &node)
	}
	if len(seq.Content) == 0 {
		return nil, errors.New("URI import has no nodes")
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"}, seq}}
	out, err := encode(root)
	if err != nil || len(out) > MaxNodeBytes {
		return nil, errors.New("normalized import exceeds limit")
	}
	if _, err := parse(out, MaxNodeBytes); err != nil {
		return nil, err
	}
	return out, nil
}
