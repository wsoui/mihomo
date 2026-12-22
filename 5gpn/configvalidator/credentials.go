package configvalidator

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	ssh "github.com/metacubex/ssh"
)

// credentialAsset is unresolved evidence metadata, not permission to open a
// path. It deliberately excludes both caller-selected paths and secret values.
// The partial option checker rejects unresolved requirements until a trusted,
// independently bound asset catalog exists.
type credentialAsset struct {
	Protocol string
	Field    string
}

// checkCredentialOptions uses the already weak-decoded type-only schemas,
// never recursively interprets opaque fields, and never calls runtime loaders.
// Standard TLS, X.509 and SSH APIs do functional parsing only. Passing these
// checks is not full protocol equivalence or authority to issue approval.
func checkCredentialOptions(ctx context.Context, out any) ([]credentialAsset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var assets []credentialAsset
	pair := func(protocol, prefix, certificate, privateKey string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if certificate == "" && privateKey == "" {
			return nil
		}
		// Match the pinned loader's successful inline branch exactly, including
		// supported PEM formats, key algorithm parsing and public/private match.
		if _, err := tls.X509KeyPair([]byte(certificate), []byte(privateKey)); err == nil {
			return nil
		}
		// The pinned loader falls back to paths after ANY inline parse failure,
		// including malformed PEM and mixed inline/path pairs. Do not follow it.
		// Preserve that uncertainty as asset evidence, not a claim of validity.
		assets = append(assets, credentialAsset{protocol, prefix + "certificate"}, credentialAsset{protocol, prefix + "private-key"})
		return nil
	}
	var err error
	switch o := out.(type) {
	case *HttpOption:
		if o.TLS {
			err = pair("http", "", o.Certificate, o.PrivateKey)
		}
	case *Socks5Option:
		if o.TLS {
			err = pair("socks5", "", o.Certificate, o.PrivateKey)
		}
	case *VmessOption:
		if o.TLS {
			err = pair("vmess", "", o.Certificate, o.PrivateKey)
		}
	case *VlessOption:
		if o.TLS {
			err = pair("vless", "", o.Certificate, o.PrivateKey)
		}
		// XHTTP's separate download settings inherit each member independently.
		if ds := o.XHTTPOpts.DownloadSettings; ds != nil && o.Network == "xhttp" {
			enabled, certificate, privateKey := o.TLS, o.Certificate, o.PrivateKey
			if ds.TLS != nil {
				enabled = *ds.TLS
			}
			if ds.Certificate != nil {
				certificate = *ds.Certificate
			}
			if ds.PrivateKey != nil {
				privateKey = *ds.PrivateKey
			}
			if enabled && err == nil {
				err = pair("vless", "xhttp-opts.download-settings.", certificate, privateKey)
			}
		}
	case *TrojanOption:
		err = pair("trojan", "", o.Certificate, o.PrivateKey)
	case *AnyTLSOption:
		err = pair("anytls", "", o.Certificate, o.PrivateKey)
	case *HysteriaOption:
		err = pair("hysteria", "", o.Certificate, o.PrivateKey)
	case *Hysteria2Option:
		err = pair("hysteria2", "", o.Certificate, o.PrivateKey)
		if err == nil && o.RealmOpts.Enable {
			err = pair("hysteria2", "realm-opts.", o.RealmOpts.Certificate, o.RealmOpts.PrivateKey)
		}
	case *TuicOption:
		err = pair("tuic", "", o.Certificate, o.PrivateKey)
	case *TrustTunnelOption:
		err = pair("trusttunnel", "", o.Certificate, o.PrivateKey)
	case *SshOption:
		if o.PrivateKey != "" {
			// This marker, not generic PEM detection, is the pinned constructor's
			// exact inline/file distinction.
			if !strings.Contains(o.PrivateKey, "PRIVATE KEY") {
				assets = append(assets, credentialAsset{"ssh", "private-key"})
			} else {
				if o.PrivateKeyPassphrase != "" {
					if err := boundedSSHKey([]byte(o.PrivateKey)); err != nil {
						return nil, err
					}
					_, err = ssh.ParsePrivateKeyWithPassphrase([]byte(o.PrivateKey), []byte(o.PrivateKeyPassphrase))
				} else {
					_, err = ssh.ParsePrivateKey([]byte(o.PrivateKey))
				}
				if err != nil {
					return nil, errors.New("invalid inline SSH private key")
				}
			}
		}
		for _, hostKey := range o.HostKey {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey)); err != nil {
				return nil, errors.New("invalid SSH host key")
			}
		}
	case *MasqueOption:
		// These are base64-encoded DER keys, NEVER TLS/SSH file references.
		privateDER, e := base64.StdEncoding.DecodeString(o.PrivateKey)
		if e != nil {
			return nil, errors.New("invalid MASQUE private key encoding")
		}
		if _, e = x509.ParseECPrivateKey(privateDER); e != nil {
			return nil, errors.New("invalid MASQUE private key structure")
		}
		publicDER, e := base64.StdEncoding.DecodeString(o.PublicKey)
		if e != nil {
			return nil, errors.New("invalid MASQUE public key encoding")
		}
		publicKey, e := x509.ParsePKIXPublicKey(publicDER)
		if e != nil {
			return nil, errors.New("invalid MASQUE public key structure")
		}
		if _, ok := publicKey.(*ecdsa.PublicKey); !ok {
			return nil, errors.New("MASQUE public key must be ECDSA")
		}
		// The public key is the remote endpoint's, not the client's: no
		// public/private keypair correspondence requirement belongs here.
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return assets, nil
}

// bcrypt rounds are untrusted and the pinned SSH parser has no upper bound.
// Admit the usual 16-round OpenSSH format, bounded at 32; larger work factors
// remain unsupported, not invalidated as cryptographic formats. This does not
// weaken or rewrite credentials. Other encrypted PEM formats do not use this
// attacker-controlled bcrypt loop and retain library parsing.
func boundedSSHKey(data []byte) error {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return nil
	}
	const magic = "openssh-key-v1\x00"
	if !strings.HasPrefix(string(block.Bytes), magic) {
		return errors.New("invalid inline SSH private key")
	}
	var envelope struct {
		CipherName string
		KDFName    string
		KDFOptions string
		Rest       []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(block.Bytes[len(magic):], &envelope) != nil {
		return errors.New("invalid inline SSH private key")
	}
	if envelope.KDFName != "bcrypt" {
		return nil
	}
	var options struct {
		Salt   string
		Rounds uint32
	}
	if ssh.Unmarshal([]byte(envelope.KDFOptions), &options) != nil {
		return errors.New("invalid inline SSH private key")
	}
	if options.Rounds > 32 {
		return errors.New("encrypted SSH key exceeds supported validation work budget")
	}
	return nil
}
