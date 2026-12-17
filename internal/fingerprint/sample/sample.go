// Package sample builds the answer a probe would draw from a service, with
// a given text at the part a fingerprint reads: a header line inside an
// HTTP answer, a banner after a reply code, a version string inside a MySQL
// handshake, a system description inside an SNMP response, a distinguished
// name inside a certificate. It lets the example texts a converted
// fingerprint's source gives be run through RaadMap's own matcher, so the
// conversion is checked the way a scan reads the service (tools/convert,
// and db/converted_test.go).
package sample

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"html"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
)

// Wrap puts an example text where a scan finds it: in the answer probeID
// draws, at the part an entry reads. It reports false when the text cannot
// stand there, for example a header value with a line break in it.
func Wrap(probeID, part, text string) ([]byte, bool) {
	switch {
	case strings.HasPrefix(part, fingerprint.PartHeaderPrefix):
		if strings.ContainsAny(text, "\r\n") {
			return nil, false
		}
		status := "HTTP/1.1 200 OK"
		switch {
		case strings.HasPrefix(probeID, "rtsp-"):
			status = "RTSP/1.0 200 OK"
		case strings.Contains(probeID, "sip-"):
			status = "SIP/2.0 200 OK"
		}
		name := strings.TrimPrefix(part, fingerprint.PartHeaderPrefix)
		return []byte(status + "\r\n" + name + ": " + text + "\r\n\r\n"), true
	case part == fingerprint.PartTitle:
		return []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>" +
			html.EscapeString(text) + "</title></head></html>"), true
	case part == fingerprint.PartSSHSoftware:
		return []byte("SSH-2.0-" + text + "\r\n"), !strings.ContainsAny(text, "\r\n")
	case part == fingerprint.PartBanner:
		return []byte("220 " + text + "\r\n"), !strings.ContainsAny(text, "\r\n")
	case part == fingerprint.PartTelnetText:
		return []byte(text), true
	case part == fingerprint.PartMySQLVersion:
		return mysqlPacket(append(append([]byte{0x0A}, text...), 0, 1, 0, 0, 0)), true
	case part == fingerprint.PartMySQLError:
		return mysqlPacket(append([]byte{0xFF, 0x6A, 0x04, '#', 'H', 'Y', '0', '0', '0'}, text...)), true
	case part == fingerprint.PartSNMPSysDescr:
		return snmpResponse("1.3.6.1.4.1.8072.3.2.10", text), true
	case part == fingerprint.PartSNMPSystem:
		oid, descr, _ := strings.Cut(text, " ")
		return snmpResponse(oid, descr), true
	case part == fingerprint.PartDNSText:
		msg := dnsTXTResponse(text)
		if probeID == "dns-version-bind" {
			msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
		}
		return msg, true
	case part == fingerprint.PartCertSubject || part == fingerprint.PartCertIssuer:
		return certificate(part, text)
	case part == "":
		return []byte(text), true
	}
	return nil, false
}

// mysqlPacket frames a payload as the first MySQL packet.
func mysqlPacket(payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0}, payload...)
}

// snmpResponse builds an SNMPv2c response carrying sysDescr.0 and
// sysObjectID.0.
func snmpResponse(oid, descr string) []byte {
	encodedOID, ok := encodeOID(oid)
	if !ok {
		encodedOID, _ = encodeOID("1.3.6.1.4.1.8072.3.2.10")
	}
	bind := func(name []byte, tag byte, value []byte) []byte {
		return ber(0x30, append(ber(0x06, name), ber(tag, value)...))
	}
	sysDescr, _ := encodeOID("1.3.6.1.2.1.1.1.0")
	sysObjectID, _ := encodeOID("1.3.6.1.2.1.1.2.0")
	list := append(bind(sysDescr, 0x04, []byte(descr)), bind(sysObjectID, 0x06, encodedOID)...)
	pdu := ber(0x02, []byte{1})
	pdu = append(pdu, ber(0x02, []byte{0})...)
	pdu = append(pdu, ber(0x02, []byte{0})...)
	pdu = append(pdu, ber(0x30, list)...)
	msg := ber(0x02, []byte{1})
	msg = append(msg, ber(0x04, []byte("public"))...)
	msg = append(msg, ber(0xA2, pdu)...)
	return ber(0x30, msg)
}

// ber encodes one element with a definite length.
func ber(tag byte, content []byte) []byte {
	n := len(content)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, content...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, content...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, content...)
	}
}

// encodeOID encodes a dotted object identifier.
func encodeOID(dotted string) ([]byte, bool) {
	parts := strings.Split(dotted, ".")
	if len(parts) < 2 {
		return nil, false
	}
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 56)
		if err != nil {
			return nil, false
		}
		arcs[i] = v
	}
	out := base128(nil, arcs[0]*40+arcs[1])
	for _, a := range arcs[2:] {
		out = base128(out, a)
	}
	return out, true
}

// base128 appends v in the base 128 form of X.690 s8.19.2.
func base128(out []byte, v uint64) []byte {
	var tmp []byte
	tmp = append(tmp, byte(v&0x7F))
	for v >>= 7; v > 0; v >>= 7 {
		tmp = append(tmp, byte(v&0x7F)|0x80)
	}
	for i := len(tmp) - 1; i >= 0; i-- {
		out = append(out, tmp[i])
	}
	return out
}

// dnsTXTResponse builds a DNS response with one question and one TXT
// answer holding text.
func dnsTXTResponse(text string) []byte {
	msg := []byte{0x54, 0x4D, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0}
	name := []byte{7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0}
	msg = append(msg, name...)
	msg = append(msg, 0, 16, 0, 3)
	msg = append(msg, 0xC0, 12, 0, 16, 0, 3, 0, 0, 0, 0)
	var rdata []byte
	for rest := []byte(text); ; {
		chunk := rest[:min(len(rest), 255)]
		rdata = append(rdata, byte(len(chunk)))
		rdata = append(rdata, chunk...)
		rest = rest[len(chunk):]
		if len(rest) == 0 {
			break
		}
	}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	return append(msg, rdata...)
}

// dnAttributes maps the attribute names a distinguished name string uses
// to their object identifiers (RFC 4514 s3).
var dnAttributes = map[string]asn1.ObjectIdentifier{
	"CN": {2, 5, 4, 3}, "C": {2, 5, 4, 6}, "L": {2, 5, 4, 7}, "ST": {2, 5, 4, 8},
	"STREET": {2, 5, 4, 9}, "O": {2, 5, 4, 10}, "OU": {2, 5, 4, 11},
	"SERIALNUMBER": {2, 5, 4, 5}, "POSTALCODE": {2, 5, 4, 17},
}

// certificate builds a certificate whose subject or issuer is the
// distinguished name text, written by Go the way RaadMap reads it back.
func certificate(part, text string) ([]byte, bool) {
	name, ok := parseDN(text)
	if !ok {
		return nil, false
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	parent := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: tpl.NotBefore, NotAfter: tpl.NotAfter}
	if part == fingerprint.PartCertSubject {
		tpl.Subject = name
	} else {
		tpl.Subject = pkix.Name{CommonName: "subject"}
		parent.Subject = name
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, key)
	if err != nil {
		return nil, false
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false
	}
	got := cert.Subject.String()
	if part == fingerprint.PartCertIssuer {
		got = cert.Issuer.String()
	}
	return der, got == text
}

// parseDN reads a distinguished name string of RFC 4514 into a name whose
// String method gives the same text back.
func parseDN(text string) (pkix.Name, bool) {
	var rdns pkix.RDNSequence
	var cur bytes.Buffer
	var parts []string
	escaped := false
	for _, r := range text {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	for i := len(parts) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(parts[i], "=")
		oid, known := dnAttributes[strings.ToUpper(strings.TrimSpace(k))]
		if !ok || !known {
			return pkix.Name{}, false
		}
		rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: oid, Value: v}})
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdns)
	name.ExtraNames = nil
	for _, set := range rdns {
		name.ExtraNames = append(name.ExtraNames, set...)
	}
	return name, true
}
