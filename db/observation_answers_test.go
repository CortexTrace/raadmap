package db

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// This file checks single answers of the stored observations: the entry
// each must match and the extra information that entry's details must
// produce. observations_test.go checks each observation's overall
// identification.

// answerExpectation is what the database must make of one probe's answer
// in an observation: the entry that matches it and the extra information
// that entry's details add. It proves the entries the overall
// identification does not show, such as one that matches a later answer,
// and the wording of every detail.
type answerExpectation struct {
	file, probe, id, info string
}

// expectedAnswers lists the single answers checked beyond each
// observation's overall identification.
var expectedAnswers = []answerExpectation{
	{"express-4.21.2-root.yaml", "http-options", "express-4-options", "OPTIONS answered as Express 4 does"},
	{"express-5.1.0-root.yaml", "http-options", "express-5-options", "OPTIONS answered as Express 5 does"},
	{"express-5.1.0-anonymous.yaml", "http-get", "express-default-not-found", "named from its default not-found page, which Connect writes identically"},
	{"express-5.1.0-anonymous.yaml", "http-options", "express-default-not-found", "named from its default not-found page, which Connect writes identically"},
	{"openssh-debian-13-refusing.yaml", "greeting", "openssh-source-penalty", "refusing this address for now (PerSourcePenalties, OpenSSH 9.8 or later)"},
	{"prometheus-3.0.1.yaml", "http-get-redirect", "prometheus-title", ""},
	{"prometheus-2.55.1.yaml", "http-get-redirect", "prometheus-title", ""},
	{"prometheus-3.0.1.yaml", "http-get-prometheus-buildinfo", "prometheus-buildinfo", "built with Go 1.23.3"},
	{"portainer-2.19.5.yaml", "http-get", "portainer-title", ""},
	{"distribution-2.8.3.yaml", "http-get-v2", "registry-api-v2", "registry API v2 answers without sign-in"},
	{"distribution-3.1.4.yaml", "http-get-v2", "registry-api-v2", "registry API v2 answers without sign-in"},
	{"distribution-2.8.3-auth.yaml", "http-get-v2", "registry-api-v2", "registry API v2 asks for sign-in (Basic)"},
	{"distribution-3.1.4-auth.yaml", "http-get-v2", "registry-api-v2", "registry API v2 asks for sign-in (Basic)"},
	{"minio-2025-09-07-api.yaml", "http-get", "minio-server-header", "S3 API; unsigned requests refused"},
	{"jenkins-2.479.3.yaml", "http-get", "jenkins-version-header", "sign-in required"},
	{"jenkins-2.440.3.yaml", "http-get", "jenkins-version-header", "sign-in required"},
	// What services already identified state beyond product and version.
	{"mysql-8.4.yaml", "greeting", "mysql-handshake", "protocol 10; TLS offered; authentication plugin caching_sha2_password"},
	{"mariadb-10.11.yaml", "greeting", "mariadb-handshake", "protocol 10; TLS not offered; authentication plugin mysql_native_password"},
	{"postgres-16-alpine.yaml", "postgres-startup", "postgresql-auth-sasl", "asks for SCRAM-SHA-256 sign-in"},
	{"postgres-16-alpine-trust.yaml", "postgres-startup", "postgresql-auth-ok-then-error", `asks for no password (trust authentication); then refused: role "tracemap" does not exist`},
	{"redis-7-alpine.yaml", "redis-info", "redis-info", "answers INFO without a password; mode standalone; host Linux 6.12.67-linuxkit aarch64"},
	{"valkey-8-alpine.yaml", "redis-info", "valkey-info", "answers INFO without a password; mode standalone; host Linux 6.12.67-linuxkit aarch64"},
	{"redis-7-alpine-requirepass.yaml", "redis-info", "redis-noauth", "password required"},
	{"nats-2.15.yaml", "greeting", "nats-info", "no sign-in required; cluster my_cluster; built with Go 1.27.3"},
	{"nats-2.15-auth-jetstream.yaml", "greeting", "nats-info", "sign-in required; JetStream on; built with Go 1.27.3"},
	{"rabbitmq-4-amqp.yaml", "amqp-header", "rabbitmq-connection-start", "runs on Erlang/OTP 29.2; cluster rabbit@89e66fb2a0a8; sign-in mechanisms AMQPLAIN ANONYMOUS PLAIN"},
	{"rabbitmq-3.13-amqp.yaml", "amqp-header", "rabbitmq-connection-start", "runs on Erlang/OTP 26.2.5.16; cluster rabbit@d5b03cfe0467; sign-in mechanisms PLAIN AMQPLAIN"},
	{"elasticsearch-8.17.yaml", "http-get", "elasticsearch-root", "answers without sign-in; cluster docker-cluster; Lucene 9.12.0"},
	{"vault-1.18.yaml", "http-get-vault-health", "vault-sys-health", "unsealed; cluster vault-cluster-94a74682"},
	{"zookeeper-3.9.yaml", "zookeeper-srvr", "zookeeper-srvr", "mode standalone; four-letter commands answered without sign-in"},
	{"consul-1.20.yaml", "http-get-consul-version", "consul-agent-version", "default ACL policy allow"},
	{"etcd-v3.5.17.yaml", "http-get-version", "etcd-version", "cluster version 3.5.0"},
	{"dovecot-2.4-imap.yaml", "greeting", "dovecot-imap-greeting", "STARTTLS offered; plain-text sign-in refused until TLS"},
	// A mail or file transfer server's reply to its capability question.
	{"postfix-alpine-3.20.yaml", "greeting", "postfix-greeting", "host name mail.tracemap.test; message size limit 10240000 bytes; VRFY offered"},
	{"postfix-alpine-3.19.yaml", "greeting", "postfix-greeting", "host name mail.tracemap.test"},
	{"vsftpd-alpine-3.20.yaml", "greeting", "vsftpd-banner", "features EPRT EPSV MDTM PASV REST STREAM SIZE TVFS UTF8"},
	{"samba-alpine-3.20.yaml", "smb-negotiate", "smb-dialect-3.1.1", "message signing not required"},
	// memcached's statistics, which name a server whose "version" names nothing.
	{"memcached-1.6-alpine.yaml", "memcached-stats", "memcached-stats", "libevent 2.1.13-stable; 64-bit build"},
	{"memcached-1.5-alpine.yaml", "memcached-stats", "memcached-stats", "libevent 2.1.11-stable; 64-bit build"},
	{"dionaea-memcached.yaml", "memcached-stats", "memcached-stats", "libevent 2.0.22-stable; 64-bit build"},
	{"dovecot-2.4-imaps.yaml", "greeting", "dovecot-imap-greeting", "offers sign-in with PLAIN"},
	{"elasticsearch-8.17-security.yaml", "http-get", "elasticsearch-security-401", "sign-in required"},
	// Device protocols, observed in the honeypots that serve them.
	{"dionaea-pptp.yaml", "pptp-start-control", "pptp-start-control-reply", "firmware revision 1; protocol 1.0"},
	{"conpot-s7.yaml", "s7-identify", "s7-communication", "module type IM151-8 PN/DP CPU; module Siemens, SIMATIC, S7-200; serial 88111222; system Technodrome; plant Mouser Factory"},
	{"conpot-enip.yaml", "enip-list-identity", "enip-identity", "product 1756-L61/B LOGIX5561; vendor ID 1; programmable logic controller; product code 54; serial 0x006c061a"},
}

// TestObservationAnswers checks expectedAnswers against the first answer
// each observation holds for the probe.
func TestObservationAnswers(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range expectedAnswers {
		obs, err := readObservation(filepath.Join("observations", want.file))
		if err != nil {
			t.Errorf("%s: %v", want.file, err)
			continue
		}
		data, found, err := obs.firstAnswer(want.probe)
		if err != nil || !found {
			t.Errorf("%s: no usable %s answer (%v)", want.file, want.probe, err)
			continue
		}
		got, _ := d.Match(want.probe, data)
		if got.ID != want.id || got.Info != want.info {
			t.Errorf("%s %s: got %s info %q, want %s info %q", want.file, want.probe, got.ID, got.Info, want.id, want.info)
		}
	}
}

// answerVariant is a recorded answer with one part changed to a value the
// service's own documentation gives but no observed build sent, such as a
// sealed Vault. It proves the other branch of a detail without a second
// service to observe; the change is always the smallest that states the
// other value.
type answerVariant struct {
	file, probe string
	// old is replaced by replacement, once; it must occur in the answer.
	old, replacement string
	// info is the extra information the changed answer must produce.
	info string
}

// smbSecurityModeOffset is where the NEGOTIATE response's SecurityMode
// field starts: after the 4-byte transport header, the 64-byte SMB2 header
// and the 2-byte structure size ([MS-SMB2] 2.2.4).
const smbSecurityModeOffset = 4 + 64 + 2

// expectedVariants lists the changed answers checked.
var expectedVariants = []answerVariant{
	// SecurityMode 0x0003: signing enabled and required.
	{"samba-alpine-3.20.yaml", "smb-negotiate", "A\x00\x01\x00\x11\x03", "A\x00\x03\x00\x11\x03", "message signing required"},
	{"vault-1.18.yaml", "http-get-vault-health", `"initialized":true,"sealed":false`, `"initialized":false,"sealed":true`, "not initialised; sealed; cluster vault-cluster-94a74682"},
	{"vault-1.18.yaml", "http-get-vault-health", `"standby":false`, `"standby":true`, "unsealed; standby node; cluster vault-cluster-94a74682"},
	{"dovecot-2.4-imap.yaml", "greeting", "STARTTLS LOGINDISABLED", "AUTH=PLAIN AUTH=LOGIN", "offers sign-in with PLAIN"},
	// Extensions the observed Postfix did not offer, in the form their RFCs give.
	{"postfix-alpine-3.20.yaml", "greeting", "250-VRFY\r\n", "250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n", "host name mail.tracemap.test; STARTTLS offered; sign-in mechanisms PLAIN LOGIN; message size limit 10240000 bytes"},
	{"vsftpd-alpine-3.20.yaml", "greeting", " UTF8\r\n", " AUTH TLS\r\n UTF8\r\n", "TLS offered (AUTH TLS); features EPRT EPSV MDTM PASV REST STREAM SIZE TVFS AUTH TLS UTF8"},
	// A reply to CAPA in the form of RFC 2449 s5, after the observed greeting.
	{"dovecot-2.4-pop3.yaml", "greeting", "ready.\r\n", "ready.\r\n+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nSTLS\r\nUSER\r\nSASL PLAIN CRAM-MD5\r\n.\r\n", "STLS offered; sign-in mechanisms PLAIN CRAM-MD5; USER and PASS sign-in offered"},
	// A greeting without capabilities, then the reply to CAPABILITY (RFC 3501 s7.2.1).
	{"dovecot-2.4-imap.yaml", "greeting", "[CAPABILITY IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ STARTTLS LOGINDISABLED] Dovecot ready.\r\n", "Dovecot ready.\r\n* CAPABILITY IMAP4rev1 STARTTLS AUTH=GSSAPI LOGINDISABLED\r\nTM1 OK done\r\n", "STARTTLS offered; plain-text sign-in refused until TLS; offers sign-in with GSSAPI"},
}

// TestObservationVariants checks expectedVariants.
func TestObservationVariants(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range expectedVariants {
		obs, err := readObservation(filepath.Join("observations", v.file))
		if err != nil {
			t.Errorf("%s: %v", v.file, err)
			continue
		}
		data, found, err := obs.firstAnswer(v.probe)
		if err != nil || !found {
			t.Errorf("%s: no usable %s answer (%v)", v.file, v.probe, err)
			continue
		}
		old, errOld := output.Unquote(v.old)
		replacement, errNew := output.Unquote(v.replacement)
		if errOld != nil || errNew != nil || !bytes.Contains(data, old) {
			t.Errorf("%s %s: the part to change (%q) is not in the answer", v.file, v.probe, v.old)
			continue
		}
		changed := bytes.Replace(data, old, replacement, 1)
		if got, _ := d.Match(v.probe, changed); got.Info != v.info {
			t.Errorf("%s %s with %q: info %q, want %q", v.file, v.probe, v.replacement, got.Info, v.info)
		}
	}
}

// TestSMBSecurityModeOffset makes sure the variant above changes the
// field it means to: the two bytes at smbSecurityModeOffset.
func TestSMBSecurityModeOffset(t *testing.T) {
	obs, err := readObservation(filepath.Join("observations", "samba-alpine-3.20.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	data, found, err := obs.firstAnswer("smb-negotiate")
	if err != nil || !found || len(data) < smbSecurityModeOffset+2 {
		t.Fatalf("no usable answer: %v", err)
	}
	if got := data[smbSecurityModeOffset : smbSecurityModeOffset+2]; !bytes.Equal(got, []byte{0x01, 0x00}) {
		t.Errorf("SecurityMode bytes = %x, want 0100 (signing enabled, not required)", got)
	}
}

// firstAnswer returns the bytes of the first answer to probeID.
func (o storedObservation) firstAnswer(probeID string) (data []byte, found bool, err error) {
	for _, a := range o.Answers {
		if a.Probe == probeID {
			data, err = output.Unquote(a.Data)
			return data, true, err
		}
	}
	return nil, false, nil
}

// netbiosExpectation is what the entries written for port 445 must make
// of the two parts of a port 139 answer (probe.SplitNetBIOSSession): the
// NEGOTIATE response, read as smb-negotiate's answer, and the NTLM
// challenge, read as smb-ntlm's. The detail stage reads them this way, so
// port 139 is named as port 445 is.
type netbiosExpectation struct {
	file                       string
	negotiateID, negotiateInfo string
	challengeID, challengeInfo string
	challengeProduct           string
}

// expectedNetBIOS lists the port 139 observations checked.
var expectedNetBIOS = []netbiosExpectation{
	{"samba-alpine-3.20-139.yaml", "smb-dialect-3.1.1", "message signing not required",
		"samba-smb-ntlm", "computer RAADMAPOBS; domain RAADMAPOBS; NTLM version 6.1.0", "Samba"},
	{"samba-ad-dc-debian-13-139.yaml", "smb-dialect-3.1.1", "message signing required",
		"samba-smb-ntlm", "computer AE33204AE5CB; domain LAB; DNS domain lab.raadmap.test; NTLM version 6.1.0", "Samba"},
}

// TestNetBIOSAnswersReadAsPort445 checks expectedNetBIOS.
func TestNetBIOSAnswersReadAsPort445(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range expectedNetBIOS {
		obs, err := readObservation(filepath.Join("observations", want.file))
		if err != nil {
			t.Errorf("%s: %v", want.file, err)
			continue
		}
		data, found, err := obs.firstAnswer(probe.IDNetBIOSSession)
		if err != nil || !found {
			t.Errorf("%s: no usable %s answer (%v)", want.file, probe.IDNetBIOSSession, err)
			continue
		}
		negotiate, challenge, ok := probe.SplitNetBIOSSession(data)
		if !ok {
			t.Errorf("%s: the answer is not a granted session", want.file)
			continue
		}
		if got, _ := d.Match(probe.IDSMBNegotiate, negotiate); got.ID != want.negotiateID || got.Info != want.negotiateInfo {
			t.Errorf("%s NEGOTIATE: got %s info %q, want %s info %q", want.file, got.ID, got.Info, want.negotiateID, want.negotiateInfo)
		}
		got, _ := d.Match(probe.IDSMBNTLM, challenge)
		if got.ID != want.challengeID || got.Product != want.challengeProduct || got.Info != want.challengeInfo {
			t.Errorf("%s challenge: got %s %q info %q, want %s %q info %q",
				want.file, got.ID, got.Product, got.Info, want.challengeID, want.challengeProduct, want.challengeInfo)
		}
	}
}
