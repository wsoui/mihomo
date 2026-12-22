package configvalidator

// Pure reference excerpt from common/convert's pinned simple-URI branch.
// Source-parity test below ensures it is not a hand-maintained approximation.
import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func referenceDecodeBase64(buf []byte) []byte {
	dBuf := make([]byte, base64.RawStdEncoding.DecodedLen(len(buf)))
	n, err := base64.RawStdEncoding.Decode(dBuf, buf)
	if err != nil {
		n, err = base64.StdEncoding.Decode(dBuf, buf)
		if err != nil {
			return buf
		}
	}
	return dBuf[:n]
}
func referenceUniqueName(names map[string]int, name string) string {
	if index, ok := names[name]; ok {
		index++
		names[name] = index
		name = fmt.Sprintf("%s-%02d", name, index)
	} else {
		names[name] = 0
	}
	return name
}
func referenceSimpleURI(line string) []map[string]any {
	proxies := []map[string]any{}
	names := map[string]int{}
	for _, line := range []string{line} {
		scheme, _, _ := strings.Cut(line, "://")
		scheme = strings.ToLower(scheme)
		switch scheme {
		case "socks", "socks5", "socks5h", "http", "https":
			link, err := url.Parse(line)
			if err != nil {
				continue
			}
			server := link.Hostname()
			if server == "" {
				continue
			}
			portStr := link.Port()
			if portStr == "" {
				continue
			}
			remarks := link.Fragment
			if remarks == "" {
				remarks = fmt.Sprintf("%s:%s", server, portStr)
			}
			name := referenceUniqueName(names, remarks)
			encodeStr := link.User.String()
			var username, password string
			if encodeStr != "" {
				decodeStr := string(referenceDecodeBase64([]byte(encodeStr)))
				splitStr := strings.Split(decodeStr, ":")

				// todo: should use url.QueryUnescape ?
				username = splitStr[0]
				if len(splitStr) == 2 {
					password = splitStr[1]
				}
			}
			socks := make(map[string]any, 10)
			socks["name"] = name
			socks["type"] = func() string {
				switch scheme {
				case "socks", "socks5", "socks5h":
					return "socks5"
				case "http", "https":
					return "http"
				}
				return scheme
			}()
			socks["server"] = server
			socks["port"] = portStr
			socks["username"] = username
			socks["password"] = password
			socks["skip-cert-verify"] = true
			if scheme == "https" {
				socks["tls"] = true
			}

			proxies = append(proxies, socks)

		}
	}
	return proxies
}

func TestSimpleURIReferenceSourceParity(t *testing.T) {
	assertSimpleURIReferenceParity(t)
}
