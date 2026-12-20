package outbound

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type proxyProtocolTestConn struct {
	bytes.Buffer
	local, remote net.Addr
}

func (c *proxyProtocolTestConn) LocalAddr() net.Addr            { return c.local }
func (c *proxyProtocolTestConn) RemoteAddr() net.Addr           { return c.remote }
func (*proxyProtocolTestConn) Close() error                     { return nil }
func (*proxyProtocolTestConn) SetDeadline(time.Time) error      { return nil }
func (*proxyProtocolTestConn) SetReadDeadline(time.Time) error  { return nil }
func (*proxyProtocolTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestShadowsocksProxyProtocolHeaderInteroperability(t *testing.T) {
	for _, tc := range []struct {
		name, local, remote, source string
		want                        string
	}{
		{"IPv4 metadata", "192.0.2.2", "198.51.100.3", "203.0.113.4", "PROXY TCP4 203.0.113.4 198.51.100.3 1234 8443\r\n"},
		{"IPv6 metadata", "2001:db8::2", "2001:db8::3", "2001:db8::4", "PROXY TCP6 2001:db8::4 2001:db8::3 1234 8443\r\n"},
		{"missing metadata", "192.0.2.2", "198.51.100.3", "", "PROXY TCP4 192.0.2.2 198.51.100.3 4321 8443\r\n"},
		{"mixed families", "192.0.2.2", "2001:db8::3", "203.0.113.4", "PROXY UNKNOWN\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &proxyProtocolTestConn{local: &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 4321}, remote: &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 8443}}
			var metadata *C.Metadata
			if tc.source != "" {
				metadata = &C.Metadata{SrcIP: netip.MustParseAddr(tc.source), SrcPort: 1234}
			}
			if err := writeProxyProtocolV1Header(c, metadata); err != nil {
				t.Fatal(err)
			}
			if got := c.String(); got != tc.want {
				t.Fatalf("header = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestShadowsocksProxyProtocolExplicitOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		ss, err := NewShadowSocks(ShadowSocksOption{Name: "test", Server: "192.0.2.1", Port: 8388, Cipher: "aes-128-gcm", Password: "functional-test", ProxyProtocol: enabled})
		if err != nil {
			t.Fatal(err)
		}
		if ss.option.ProxyProtocol != enabled {
			t.Fatalf("option = %v, want %v", ss.option.ProxyProtocol, enabled)
		}
		_ = ss.Close()
	}
	if (ShadowSocksOption{}).ProxyProtocol {
		t.Fatal("default must be false")
	}
}
