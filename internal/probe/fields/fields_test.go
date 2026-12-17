package fields

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestBanner(t *testing.T) {
	cases := map[string]string{
		"220 mail.example ESMTP Postfix\r\n":                 "mail.example ESMTP Postfix",
		"220-FileZilla Server 1.8.0\r\n220 more\r\n":         "FileZilla Server 1.8.0",
		"+OK Dovecot ready.\r\n":                             "Dovecot ready.",
		"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready": "Dovecot ready",
		"200 news.example InterNetNews server INN 2.7\r\n":   "news.example InterNetNews server INN 2.7",
	}
	for in, want := range cases {
		if got, ok := Banner([]byte(in)); !ok || got != want {
			t.Errorf("Banner(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "Welcome\r\n", "22222222222222222222", "2220000 ****\r\n"} {
		if got, ok := Banner([]byte(in)); ok {
			t.Errorf("Banner(%q) = %q; a line with no reply code has no banner", in, got)
		}
	}
}

func TestSSHSoftware(t *testing.T) {
	got, ok := SSHSoftware([]byte("a preamble line\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n\x00\x00"))
	if !ok || got != "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20" {
		t.Errorf("got %q, %v", got, ok)
	}
	if _, ok := SSHSoftware([]byte("HTTP/1.1 200 OK\r\n")); ok {
		t.Error("an HTTP answer has no SSH software field")
	}
}

func TestTelnetText(t *testing.T) {
	answer := []byte{0xFF, 0xFD, 0x18, 0xFF, 0xFA, 0x18, 0x01, 0xFF, 0xF0, 'l', 'o', 'g', 'i', 'n', ':', ' ', 0xFF, 0xFB, 0x01}
	if got, ok := TelnetText(answer); !ok || got != "login:" {
		t.Errorf("got %q, %v", got, ok)
	}
	if _, ok := TelnetText([]byte{0xFF, 0xFD, 0x01}); ok {
		t.Error("negotiation alone has no text")
	}
}

func TestMySQL(t *testing.T) {
	handshake := []byte{0x19, 0, 0, 0, 0x0A}
	handshake = append(handshake, "8.0.36-0ubuntu0.22.04.1"...)
	handshake = append(handshake, 0, 1, 2, 3)
	if got, ok := MySQLVersion(handshake); !ok || got != "8.0.36-0ubuntu0.22.04.1" {
		t.Errorf("version: got %q, %v", got, ok)
	}
	refusal := []byte{0x42, 0, 0, 0, 0xFF, 0x6A, 0x04}
	refusal = append(refusal, "Host '10.0.0.5' is not allowed to connect to this MySQL server"...)
	if got, ok := MySQLError(refusal); !ok || got != "Host '10.0.0.5' is not allowed to connect to this MySQL server" {
		t.Errorf("error: got %q, %v", got, ok)
	}
	if _, ok := MySQLVersion(refusal); ok {
		t.Error("an error packet has no version")
	}
	if _, ok := MySQLVersion([]byte{0x00, 0, 0, 0, 0x0A}); ok {
		t.Error("a packet of no length has no version")
	}
}

func TestDNSText(t *testing.T) {
	msg := []byte{0x54, 0x4D, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0,
		7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3,
		0xC0, 12, 0, 16, 0, 3, 0, 0, 0, 0, 0, 7, 6, '9', '.', '1', '8', '.', '1'}
	if got, ok := DNSText(msg, false); !ok || got != "9.18.1" {
		t.Errorf("udp: got %q, %v", got, ok)
	}
	tcp := append([]byte{0, byte(len(msg))}, msg...)
	if got, ok := DNSText(tcp, true); !ok || got != "9.18.1" {
		t.Errorf("tcp: got %q, %v", got, ok)
	}
	if _, ok := DNSText(msg[:20], false); ok {
		t.Error("a cut message gives no text")
	}
}

func TestSNMP(t *testing.T) {
	// An SNMPv2c response carrying sysDescr.0 = "Linux gw" and
	// sysObjectID.0 = 1.3.6.1.4.1.8072.3.2.10.
	descrBind := []byte{0x30, 0x14, 0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 1, 0, 0x04, 0x08, 'L', 'i', 'n', 'u', 'x', ' ', 'g', 'w'}
	oidBind := []byte{0x30, 0x16, 0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 2, 0, 0x06, 0x0A, 0x2B, 6, 1, 4, 1, 0xBF, 0x08, 3, 2, 10}
	list := append([]byte{0x30, byte(len(descrBind) + len(oidBind))}, append(descrBind, oidBind...)...)
	pdu := append([]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, list...)
	pdu = append([]byte{0xA2, byte(len(pdu))}, pdu...)
	msg := append([]byte{0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'}, pdu...)
	msg = append([]byte{0x30, byte(len(msg))}, msg...)
	if got, ok := SNMPSysDescr(msg); !ok || got != "Linux gw" {
		t.Errorf("sysDescr: got %q, %v", got, ok)
	}
	if got, ok := SNMPSystem(msg); !ok || got != "1.3.6.1.4.1.8072.3.2.10 Linux gw" {
		t.Errorf("system: got %q, %v", got, ok)
	}
	if _, ok := SNMPSysDescr(msg[:len(msg)-5]); ok {
		t.Error("a cut response gives no description")
	}
}

func TestCertificateNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0),
		Subject: pkix.Name{CommonName: "router.example", Organization: []string{"Example Ltd"}, Country: []string{"GB"}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := CertificateSubject(der); !ok || got != "CN=router.example,O=Example Ltd,C=GB" {
		t.Errorf("subject: got %q, %v", got, ok)
	}
	if got, ok := CertificateIssuer(der); !ok || got != "CN=router.example,O=Example Ltd,C=GB" {
		t.Errorf("issuer: got %q, %v", got, ok)
	}
	if _, ok := CertificateSubject([]byte("not a certificate")); ok {
		t.Error("bytes that are not a certificate give no subject")
	}
}
