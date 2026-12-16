package doclab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"
)

// This file gives the stand-in web application its TLS. The certificate is
// made afresh on every start, with a new key, and signs itself; what a
// report prints of it (its names, the kind and size of its key, the dates
// it is valid between) is fixed below, so that every run prints the same.

// What the laboratory's certificate states.
const (
	// certificateName is its subject and its one alternative name.
	certificateName = "web.lab.test"
	// certificateSerial is its serial number.
	certificateSerial = 2099
)

// The certificate is valid between two fixed days. The second is in the
// year of the invented identifiers, far enough off that no run finds the
// certificate expired.
var (
	certificateFrom  = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	certificateUntil = time.Date(2099, time.January, 1, 0, 0, 0, 0, time.UTC)
)

// insideTLS wraps a listener so that each connection begins with a TLS
// handshake, as a web server on an HTTPS port does. It offers HTTP/1.1
// only, which is all the stand-in speaks.
func insideTLS(inner net.Listener) (net.Listener, error) {
	certificate, err := selfSigned()
	if err != nil {
		return nil, err
	}
	return tls.NewListener(inner, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}), nil
}

// selfSigned makes the laboratory's certificate with a new key.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(certificateSerial),
		Subject:      pkix.Name{CommonName: certificateName},
		DNSNames:     []string{certificateName},
		NotBefore:    certificateFrom,
		NotAfter:     certificateUntil,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
