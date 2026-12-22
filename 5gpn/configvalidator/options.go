package configvalidator

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"gopkg.in/yaml.v3"
)

// Keep DNSPrefer's text hook without importing constant's runtime dependency
// graph. Unknown strings default to dual; non-string scalar conversion is
// performed by the same weak decoder as the runtime.
type optionDNSPrefer int

func (d *optionDNSPrefer) UnmarshalText(data []byte) error {
	*d = 0
	for i, name := range []string{"dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"} {
		if strings.EqualFold(string(data), name) {
			*d = optionDNSPrefer(i)
			break
		}
	}
	return nil
}

func optionSchema(typ string) any {
	switch typ {
	case "ss":
		return &ShadowSocksOption{}
	case "ssr":
		return &ShadowSocksROption{}
	case "socks5":
		return &Socks5Option{}
	case "http":
		return &HttpOption{}
	case "vmess":
		return &VmessOption{}
	case "vless":
		return &VlessOption{}
	case "snell":
		return &SnellOption{}
	case "trojan":
		return &TrojanOption{}
	case "hysteria":
		return &HysteriaOption{}
	case "hysteria2":
		return &Hysteria2Option{}
	case "tuic":
		return &TuicOption{}
	case "shadowquic":
		return &ShadowQuicOption{}
	case "gost-relay":
		return &GostRelayOption{}
	case "ssh":
		return &SshOption{}
	case "mieru":
		return &MieruOption{}
	case "anytls":
		return &AnyTLSOption{}
	case "sudoku":
		return &SudokuOption{}
	case "masque":
		return &MasqueOption{}
	case "trusttunnel":
		return &TrustTunnelOption{}
	}
	return nil
}

func optionDecoder() *structure.Decoder {
	return structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
}

// decodeOptions decodes only a pre-budgeted, plain syntax node into maps of
// built-in YAML values and then into our type-only schema. Neither destination
// can invoke runtime adapter/provider/credential hooks. The syntax node is
// never re-encoded from these lossy weak values: opaque input stays untouched.
func decodeOptions(n *yaml.Node) (any, map[string]any, error) {
	typ, err := scalar(field(n, "type"))
	if err != nil {
		return nil, nil, err
	}
	out := optionSchema(typ)
	if out == nil {
		return nil, nil, errors.New("unsupported changed proxy type")
	}
	var mapping map[string]any
	if n.Kind != yaml.MappingNode || n.Decode(&mapping) != nil {
		return nil, nil, errors.New("plain proxy mapping required")
	}
	if err := optionDecoder().Decode(mapping, out); err != nil {
		// Decoder errors can embed passwords/certificate material. Do not let
		// raw conversion errors escape into verdicts or caller diagnostics.
		return nil, nil, errors.New("invalid proxy option encoding")
	}
	if mux, ok := mapping["smux"].(map[string]any); ok {
		if protocol, ok := mux["protocol"].(string); ok && strings.EqualFold(strings.TrimSpace(protocol), "h2mux") {
			return nil, nil, errors.New("unsupported imported mux protocol")
		}
		var opts SingMuxOption
		if optionDecoder().Decode(mux, &opts) != nil {
			return nil, nil, errors.New("invalid mux option encoding")
		}
		if opts.Enabled && opts.Protocol != "" && opts.Protocol != "smux" && opts.Protocol != "yamux" {
			return nil, nil, errors.New("unsupported enabled mux protocol")
		}
	}
	return out, mapping, nil
}

// checkChangedOptions adds actual independent decoding and the proven pure
// constructor conditions below. Unchanged legacy leaves are deliberately not
// reinterpreted. Success is only a partial proof and MUST NOT issue approval.
func checkChangedOptions(ctx context.Context, nodes []*yaml.Node) error {
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		out, mapping, err := decodeOptions(n)
		if err != nil {
			return err
		}
		if complete, err := checkPlainProxyAdmission(ctx, out, mapping); err != nil {
			return err
		} else if complete {
			// Complete only for this narrow constructor profile. The enclosing
			// transaction/reference checks and final no-approval gate still run.
			continue
		}
		assets, err := checkCredentialOptions(ctx, out)
		if err != nil {
			return err
		}
		if len(assets) != 0 {
			return errors.New("independent credential asset evidence unavailable")
		}
		switch o := out.(type) {
		case *HttpOption:
			if o.TLS && !validPin(o.Fingerprint) {
				return errors.New("invalid certificate pin encoding")
			}
		case *Socks5Option:
			if o.TLS && !validPin(o.Fingerprint) {
				return errors.New("invalid certificate pin encoding")
			}
		case *GostRelayOption:
			if o.Server == "" || o.Port <= 0 || o.Port > 65535 {
				return errors.New("invalid relay endpoint")
			}
		case *VmessOption:
			if err := checkTransportOptions(o.TLS, o.Network, o.ECHOpts, o.ShadowTLSOpts, o.RestlsOpts, o.JLSOpts, o.RealityOpts, o.TLSMirrorOpts.PrimaryKey != ""); err != nil {
				return err
			}
			switch strings.ToLower(o.Cipher) {
			case "auto", "none", "zero", "aes-128-cfb", "aes-128-gcm", "chacha20-poly1305":
			default:
				return errors.New("unsupported vmess security selection")
			}
		case *VlessOption:
			if err := checkTransportOptions(o.TLS, "", o.ECHOpts, o.ShadowTLSOpts, o.RestlsOpts, o.JLSOpts, o.RealityOpts, false); err != nil {
				return err
			}
			if len(o.Flow) >= 16 && o.Flow[:16] != "xtls-rprx-vision" {
				return errors.New("unsupported vless flow")
			}
		case *TrojanOption:
			if err := checkTransportOptions(true, "", o.ECHOpts, o.ShadowTLSOpts, o.RestlsOpts, o.JLSOpts, o.RealityOpts, false); err != nil {
				return err
			}
			if o.SSOpts.Enabled && o.SSOpts.Password == "" {
				return errors.New("empty trojan SS password")
			}
		case *AnyTLSOption:
			if err := checkTransportOptions(true, "", o.ECHOpts, o.ShadowTLSOpts, o.RestlsOpts, o.JLSOpts, RealityOptions{}, false); err != nil {
				return err
			}
		case *HysteriaOption:
			if o.Auth != "" {
				if _, err := base64.StdEncoding.DecodeString(o.Auth); err != nil {
					return errors.New("invalid hysteria auth encoding")
				}
			}
		case *Hysteria2Option:
			if o.Obfs != "" {
				if o.ObfsPassword == "" {
					return errors.New("missing hysteria2 obfuscation password")
				}
				if o.Obfs != "salamander" && o.Obfs != "gecko" {
					return errors.New("unsupported hysteria2 obfuscation type")
				}
			}
		case *SnellOption:
			version := o.Version
			if version == 0 {
				version = 1
			}
			if version < 1 || version > 5 || (version <= 2 && o.UDP) {
				return errors.New("unsupported snell version/UDP combination")
			}
		}
	}
	return nil
}

// Pure format check matching ca.NewFingerprintVerifier's admission. This is
// parsing only: no certificate verification, cryptanalytic work or key use.
func validPin(pin string) bool {
	if pin == "" {
		return true
	}
	pin = strings.TrimSpace(strings.ReplaceAll(pin, ":", ""))
	decoded, err := hex.DecodeString(pin)
	return err == nil && len(decoded) == 32
}
