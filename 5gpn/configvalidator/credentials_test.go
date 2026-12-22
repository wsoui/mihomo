package configvalidator

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	ssh "github.com/metacubex/ssh"
	"gopkg.in/yaml.v3"
)

// Generated synthetic keys stay in process memory; these tests exercise
// established API interoperability, not cryptographic strength or attacks.
func syntheticPair(t *testing.T) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic.invalid"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic.invalid"}}, public, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestInlineTLSCredentialLibraryParity(t *testing.T) {
	certificate, key := syntheticPair(t)
	_, otherKey := syntheticPair(t)
	for _, tc := range []struct{ name, certificate, key string }{
		{"valid-expired-self-signed", certificate, key},
		{"mismatch", certificate, otherKey},
		{"malformed-certificate", "-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----", key},
		{"malformed-key", certificate, "-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----"},
		{"paths", "/never-open/certificate", "/never-open/private-key"},
		{"mixed", certificate, "/never-open/private-key"},
		{"missing-key", certificate, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, libraryError := tls.X509KeyPair([]byte(tc.certificate), []byte(tc.key))
			assets, err := checkCredentialOptions(context.Background(), &HttpOption{TLS: true, Certificate: tc.certificate, PrivateKey: tc.key})
			if err != nil || (len(assets) == 0) != (libraryError == nil) {
				t.Fatalf("inline parity: assets=%v error=%v library success=%v", assets, err, libraryError == nil)
			}
			for _, asset := range assets {
				if asset.Protocol != "http" || strings.Contains(asset.Field, "/") {
					t.Fatal("asset metadata exposed values")
				}
			}
		})
	}
	if assets, err := checkCredentialOptions(context.Background(), &HttpOption{Certificate: "ignored", PrivateKey: "ignored"}); err != nil || len(assets) != 0 {
		t.Fatal("inactive TLS options interpreted", assets, err)
	}
}

func TestTypedCredentialScopeAndWeakDecoder(t *testing.T) {
	// Case/underscore aliases and weak numeric UUID strings must use decoded
	// schema semantics. Unknown nested credential-looking data stays opaque.
	n := optionNode(t, `{name: n, type: vless, server: example.invalid, port: 443, UUID: 1234, TLS: true, Certificate: /never-open/cert, private_key: /never-open/key, opaque: {uuid: [], private-key: []}}`)
	out, _, err := decodeOptions(n)
	if err != nil {
		t.Fatal(err)
	}
	if out.(*VlessOption).UUID != "1234" {
		t.Fatal("lost weak UUID conversion")
	}
	assets, err := checkCredentialOptions(context.Background(), out)
	if err != nil || len(assets) != 2 {
		t.Fatal(assets, err)
	}
	if err := checkChangedOptions(context.Background(), []*yaml.Node{n}); err == nil || err.Error() != "independent credential asset evidence unavailable" {
		t.Fatal("unresolved credential did not fail closed", err)
	}
	if err := checkChangedOptions(context.Background(), []*yaml.Node{optionNode(t, `{name: n, type: http, server: example.invalid, port: 80, opaque: {uuid: [], certificate: [], private-key: []}}`)}); err != nil {
		t.Fatal("opaque fields interpreted", err)
	}
	for _, value := range []string{"", "arbitrary user label", "550e8400-e29b-41d4-a716-446655440000", "{550e8400-e29b-41d4-a716-446655440000}", "urn:uuid:550e8400-e29b-41d4-a716-446655440000"} {
		n := optionNode(t, "{name: n, type: vless, server: example.invalid, port: 443, uuid: '"+value+"'}")
		if err := checkChangedOptions(context.Background(), []*yaml.Node{n}); err != nil {
			t.Fatal("runtime UUIDMap-compatible value rejected", err)
		}
	}
}

func TestSSHCredentialFormats(t *testing.T) {
	_, key := syntheticPair(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "synthetic", []byte("synthetic-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	encrypted := string(pem.EncodeToMemory(block))
	for _, tc := range []struct {
		name, key, passphrase string
		bad                   bool
		assets                int
	}{
		{"inline", key, "", false, 0},
		{"encrypted", encrypted, "synthetic-passphrase", false, 0},
		{"wrong-passphrase", encrypted, "synthetic-wrong", true, 0},
		{"missing-passphrase", encrypted, "", true, 0},
		{"malformed-marker", "synthetic PRIVATE KEY malformed", "", true, 0},
		{"path", "/never-open/private-key", "", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets, err := checkCredentialOptions(context.Background(), &SshOption{PrivateKey: tc.key, PrivateKeyPassphrase: tc.passphrase, HostKey: []string{string(ssh.MarshalAuthorizedKey(host))}})
			if (err != nil) != tc.bad || len(assets) != tc.assets {
				t.Fatal(assets, err)
			}
			if err != nil && (strings.Contains(err.Error(), tc.key) || strings.Contains(err.Error(), "synthetic-passphrase")) {
				t.Fatal("credential leak")
			}
		})
	}
	if _, err := checkCredentialOptions(context.Background(), &SshOption{HostKey: []string{"synthetic malformed host"}}); err == nil {
		t.Fatal("malformed SSH host key accepted")
	}
	// Check the caller's work-factor bound before the established parser is
	// invoked; this envelope is synthetic, not an attempted password search.
	kdf := ssh.Marshal(struct {
		Salt   string
		Rounds uint32
	}{"synthetic", 33})
	envelope := ssh.Marshal(struct {
		CipherName, KDFName, KDFOptions string
		Rest                            []byte `ssh:"rest"`
	}{"aes256-ctr", "bcrypt", string(kdf), nil})
	tooExpensive := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte("openssh-key-v1\x00"), envelope...)})
	if err := boundedSSHKey(tooExpensive); err == nil || !strings.Contains(err.Error(), "work budget") {
		t.Fatal("unbounded KDF admitted", err)
	}
}

func TestMASQUECredentialStructure(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&remote.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	valid := &MasqueOption{PrivateKey: encode(privateDER), PublicKey: encode(publicDER)}
	if assets, err := checkCredentialOptions(context.Background(), valid); err != nil || len(assets) != 0 {
		t.Fatal("remote endpoint key incorrectly treated as client pair/file", assets, err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []*MasqueOption{{PrivateKey: "/never-open/key", PublicKey: valid.PublicKey}, {PrivateKey: encode([]byte("synthetic")), PublicKey: valid.PublicKey}, {PrivateKey: valid.PrivateKey, PublicKey: encode(rsaDER)}, {PrivateKey: valid.PrivateKey, PublicKey: "not-base64"}} {
		if _, err := checkCredentialOptions(context.Background(), o); err == nil {
			t.Fatal("invalid MASQUE key admitted")
		}
	}
}

func TestNestedCredentialsAndCancellation(t *testing.T) {
	certificate, key := syntheticPair(t)
	otherCertificate, _ := syntheticPair(t)
	assets, err := checkCredentialOptions(context.Background(), &VlessOption{TLS: true, Certificate: certificate, PrivateKey: key, Network: "xhttp", XHTTPOpts: XHTTPOptions{DownloadSettings: &XHTTPDownloadSettings{Certificate: &otherCertificate}}})
	want := []credentialAsset{{"vless", "xhttp-opts.download-settings.certificate"}, {"vless", "xhttp-opts.download-settings.private-key"}}
	if err != nil || !reflect.DeepEqual(assets, want) {
		t.Fatal("download key inheritance", assets, err)
	}
	assets, err = checkCredentialOptions(context.Background(), &Hysteria2Option{RealmOpts: Hysteria2RealmOption{Enable: true, Certificate: "/never-open/cert", PrivateKey: "/never-open/key"}})
	if err != nil || len(assets) != 2 || assets[0].Field != "realm-opts.certificate" {
		t.Fatal(assets, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := checkCredentialOptions(ctx, &HttpOption{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
