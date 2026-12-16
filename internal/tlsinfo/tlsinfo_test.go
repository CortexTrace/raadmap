package tlsinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestFromState(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "raadmap.test"},
		DNSNames:     []string{"raadmap.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(-time.Minute),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	info := FromState(tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
		CurveID:          tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{cert},
	}, now)
	if info.Version != "TLS 1.3" || info.CipherSuite != "TLS_AES_128_GCM_SHA256" || info.KeyExchange != "X25519MLKEM768" {
		t.Errorf("handshake fields %+v", info)
	}
	c := info.Certificate
	if c.KeyType != "ECDSA" || c.KeyBits != 256 || !c.Expired || !c.SelfSigned || c.Subject != "CN=raadmap.test" {
		t.Errorf("certificate fields %+v", c)
	}
	if FromState(tls.ConnectionState{Version: tls.VersionTLS12}, now).KeyExchange != "" {
		t.Error("RSA key transport should leave key_exchange empty")
	}
}
