package configvalidator

import (
	"context"
	"errors"
)

// checkPlainProxyAdmission recognizes a complete *constructor-admission* subset
// after decodeOptions has decoded a bounded plain node. It is NOT a Verdict,
// dialer/reference proof, TLS proof, or prediction that a connection will work.
//
// Profile: HTTP/SOCKS5 with TLS disabled and no enabled smux wrapper. TLS-ignored
// fields (including malformed/path credentials and verifier strings) are kept
// untouched, but still undergo the source option schema's weak decoding. Empty
// servers, nonstandard ports, headers, UDP and BasicOption values are not given
// extra constructor restrictions: the pinned constructors merely store them.
// In particular a dialer-proxy name is not resolved here. The independent graph
// stage remains mandatory. API-injected dialers/tunnels are not config fields.
//
// Enabled TLS/mux is outside this profile, not declared invalid; the caller must
// retain its existing partial gates and final unconditional semantic decline.
// decodeOptions' conservative h2mux exclusion also remains in force, even when
// disabled (a deliberately narrower policy than ParseProxy's disabled mux).
func checkPlainProxyAdmission(ctx context.Context, out any, mapping map[string]any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	switch o := out.(type) {
	case *HttpOption:
		if o == nil || o.TLS {
			return false, nil
		}
	case *Socks5Option:
		if o == nil || o.TLS {
			return false, nil
		}
	default:
		return false, nil
	}
	// ParseProxy only interprets map[string]any smux values. A disabled mapping
	// is still decoded there, so malformed disabled options must fail as well.
	if mux, ok := mapping["smux"].(map[string]any); ok {
		var option SingMuxOption
		if optionDecoder().Decode(mux, &option) != nil {
			return false, errors.New("invalid mux option encoding")
		}
		if option.Enabled {
			return false, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return true, nil
}
