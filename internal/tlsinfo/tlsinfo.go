// Package tlsinfo describes a completed TLS handshake in a form suitable for
// the JSON output: protocol, cipher suite, key-exchange group and the leaf
// certificate's identity, key and validity.
package tlsinfo

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"time"
)

// ed25519KeyBits is the nominal security size reported for an Ed25519 key.
const ed25519KeyBits = 256

// Info is the TLS summary attached to an output record.
type Info struct {
	// Version is the negotiated protocol, for example "TLS 1.3".
	Version string `json:"version"`
	// CipherSuite is the IANA name of the negotiated suite.
	CipherSuite string `json:"cipher_suite"`
	// KeyExchange is the negotiated group, for example "X25519MLKEM768".
	// It is empty when the handshake used RSA key transport.
	KeyExchange string `json:"key_exchange,omitempty"`
	// ALPN is the application protocol the server selected, if any.
	ALPN string `json:"alpn,omitempty"`
	// JARM is the server's JARM fingerprint: 62 characters that sum up
	// how it answered ten different TLS client hellos (internal/jarm).
	// Servers of the same TLS stack and configuration share it.
	JARM string `json:"jarm,omitempty"`
	// Certificate describes the server's leaf certificate.
	Certificate *Certificate `json:"certificate,omitempty"`
}

// Certificate is the part of the leaf certificate an operator reads first.
type Certificate struct {
	// Subject and Issuer are distinguished names in RFC 2253 form.
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// DNSNames are the subject alternative names.
	DNSNames []string `json:"dns_names,omitempty"`
	// KeyType is RSA, ECDSA, Ed25519 or the algorithm's name; KeyBits its size.
	KeyType string `json:"key_type"`
	KeyBits int    `json:"key_bits,omitempty"`
	// NotBefore and NotAfter bound the validity period, in UTC.
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// Expired reports whether NotAfter has passed.
	Expired bool `json:"expired"`
	// SelfSigned reports whether the certificate is signed by its own key.
	SelfSigned bool `json:"self_signed"`
}

// FromState builds an Info from a finished handshake. now is passed in so
// the expiry check is testable.
func FromState(cs tls.ConnectionState, now time.Time) Info {
	info := Info{
		Version:     tls.VersionName(cs.Version),
		CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
		ALPN:        cs.NegotiatedProtocol,
	}
	if cs.CurveID != 0 {
		info.KeyExchange = cs.CurveID.String()
	}
	if len(cs.PeerCertificates) > 0 {
		info.Certificate = describe(cs.PeerCertificates[0], now)
	}
	return info
}

// describe summarises one certificate.
func describe(c *x509.Certificate, now time.Time) *Certificate {
	keyType, bits := publicKey(c)
	return &Certificate{
		Subject:    c.Subject.String(),
		Issuer:     c.Issuer.String(),
		DNSNames:   c.DNSNames,
		KeyType:    keyType,
		KeyBits:    bits,
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		Expired:    now.After(c.NotAfter),
		SelfSigned: selfSigned(c),
	}
}

// selfSigned reports whether the certificate names itself as issuer and is
// signed by its own key. CheckSignatureFrom is not used because it also
// demands CA basic constraints, which many self-signed leaves lack.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// publicKey names the key algorithm and its size in bits.
func publicKey(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", ed25519KeyBits
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}
