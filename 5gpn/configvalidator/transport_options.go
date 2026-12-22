package configvalidator

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Pure admission conditions mirrored from outbound {vmess,vless,trojan,anytls}
// and their small option Parse methods. Restls scripts, TLSMirror, full ECH
// wire semantics, certificate/key loading and transport resource construction
// are intentionally NOT certified here. No runtime constructor is called.
func checkTransportOptions(tls bool, network string, ech ECHOptions, shadow ShadowTLSOptions, restls RestlsOptions, jls JLSOptions, reality RealityOptions, mirror bool) error {
	if ech.Enable && ech.Config != "" {
		if _, err := base64.StdEncoding.DecodeString(ech.Config); err != nil {
			return errors.New("invalid inline ECH encoding")
		}
	}
	shadowActive := shadow.Password != "" || shadow.Version != 0
	if shadowActive && (shadow.Version < 0 || shadow.Version > 3) {
		return errors.New("unsupported shadow TLS version")
	}
	jlsActive := jls.Username != "" || jls.Password != ""
	if jlsActive && (jls.Username == "" || jls.Password == "") {
		return errors.New("incomplete JLS credentials")
	}
	realityActive := reality.PublicKey != ""
	if realityActive {
		key, err := base64.RawURLEncoding.DecodeString(reality.PublicKey)
		if err != nil || len(key) != 32 {
			return errors.New("invalid REALITY public key encoding")
		}
		id, err := hex.DecodeString(reality.ShortID)
		if err != nil || len(id) > 8 {
			return errors.New("invalid REALITY short ID encoding")
		}
	}
	restlsActive := restls.Password != "" || restls.VersionHint != "" || restls.RestlsScript != ""
	count := 0
	for _, active := range []bool{shadowActive, restlsActive, jlsActive, realityActive, mirror} {
		if active {
			count++
		}
	}
	if count > 1 {
		return errors.New("mutually exclusive transport security modes")
	}
	if count > 0 && !tls {
		return errors.New("transport security mode requires TLS")
	}
	if (network == "mkcp" || network == "kcp") && (shadowActive || restlsActive || jlsActive) {
		return errors.New("selected security mode requires TCP transport")
	}
	return nil
}
