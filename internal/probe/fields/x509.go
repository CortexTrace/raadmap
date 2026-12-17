package fields

import "crypto/x509"

// CertificateSubject returns the subject of a DER-encoded X.509
// certificate as a distinguished name string in the order of RFC 4514
// (most specific attribute first), for example
// "CN=router.example,OU=RV340,O=Example Ltd,C=GB".
func CertificateSubject(der []byte) (string, bool) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false
	}
	s := cert.Subject.String()
	return bounded([]byte(s)), s != ""
}

// CertificateIssuer returns the issuer of a DER-encoded X.509 certificate
// in the same form as CertificateSubject.
func CertificateIssuer(der []byte) (string, bool) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false
	}
	s := cert.Issuer.String()
	return bounded([]byte(s)), s != ""
}
