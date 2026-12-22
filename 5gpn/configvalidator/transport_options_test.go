package configvalidator

import (
	"context"
	"encoding/base64"
	"gopkg.in/yaml.v3"
	"strings"
	"testing"
)

func TestPureTransportOptionCompatibility(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		typ, extra string
		ok         bool
	}{
		{"vmess", "cipher: auto", true}, {"vmess", "cipher: unsupported", false},
		{"vmess", "tls: false, shadow-tls-opts: {password: synthetic}", false},
		{"vmess", "tls: true, shadow-tls-opts: {version: 4}", false},
		{"vmess", "tls: true, shadow-tls-opts: {version: 3}, jls-opts: {username: u, password: p}", false},
		{"vmess", "tls: true, network: mkcp, shadow-tls-opts: {version: 2}", false},
		{"vmess", "tls: true, network: ws, shadow-tls-opts: {version: 2}", true},
		{"vless", "flow: arbitrary-short", true},
		{"vless", "flow: xtls-rprx-vision-udp443", true},
		{"vless", "flow: definitely-invalid-long-flow", false},
		{"vless", "tls: true, reality-opts: {public-key: '" + key + "', short-id: abcdef}", true},
		{"vless", "tls: true, reality-opts: {public-key: '" + key + "', short-id: abc}", false},
		{"vless", "tls: true, reality-opts: {public-key: invalid}", false},
		{"vless", "reality-opts: {public-key: '', short-id: invalid-but-inactive}", true},
		{"trojan", "jls-opts: {username: u, password: ''}", false},
		{"trojan", "ss-opts: {enabled: true, password: ''}", false},
		{"anytls", "ech-opts: {enable: true, config: invalid}", false},
		{"anytls", "ech-opts: {enable: false, config: invalid}", true},
		{"socks5", "tls: true, fingerprint: chrome", false},
		{"http", "tls: false, fingerprint: chrome", true},
		{"http", "tls: true, fingerprint: '" + strings.Repeat("00:", 31) + "00'", true},
		{"snell", "version: 0, udp: true", false}, {"snell", "version: 5, udp: true", true},
		{"gost-relay", "port: 0", false},
		{"hysteria", "up: '10', down: '10', auth: c3ludGhldGlj", true},
		{"hysteria", "up: '10', down: '10', auth: invalid, auth-str: synthetic", false},
		{"hysteria", "up: '10', down: '10', auth-str: arbitrary-synthetic", true},
		{"hysteria2", "obfs: salamander, obfs-password: synthetic", true},
		{"hysteria2", "obfs: gecko, obfs-password: synthetic", true},
		{"hysteria2", "obfs: gecko", false},
		{"hysteria2", "obfs: Salamander, obfs-password: synthetic", false},
		{"hysteria2", "obfs: unsupported, obfs-password: synthetic", false},
		{"hysteria2", "obfs: '', obfs-password: synthetic", true},
	} {
		t.Run(tc.typ+"/"+tc.extra, func(t *testing.T) {
			n := optionNode(t, "{name: dns, type: "+tc.typ+", server: example.invalid, port: 443, password: synthetic, uuid: arbitrary, alterId: 0, cipher: auto, psk: synthetic}")
			extra := optionNode(t, "{"+tc.extra+"}")
			for i := 0; i < len(extra.Content); i += 2 {
				if old := field(n, extra.Content[i].Value); old != nil {
					*old = *extra.Content[i+1]
				} else {
					n.Content = append(n.Content, extra.Content[i], extra.Content[i+1])
				}
			}
			err := checkChangedOptions(context.Background(), []*yaml.Node{n})
			if (err == nil) != tc.ok {
				t.Fatalf("got %v, want accepted=%v", err, tc.ok)
			}
		})
	}
}
