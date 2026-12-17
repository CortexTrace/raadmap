package probe

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// This file holds the probes of the services a Windows domain runs: Remote
// Desktop, SMB's sign-in negotiation, Kerberos, the RPC endpoint mapper
// and WinRM. None sends a credential. Where a protocol offers NTLM, the
// probe goes as far as the server's challenge, which states the computer's
// and the domain's names and the release of Windows, and stops there.

// Probe identifiers of the Windows domain services.
const (
	IDRDPNegotiate = fields.ProbeRDPNegotiate
	IDSMBNTLM      = fields.ProbeSMBNTLM
	IDKerberos     = fields.ProbeKerberos
	IDKpasswd      = fields.ProbeKpasswd
	IDEPM          = fields.ProbeEPM
	IDWSManNTLM    = fields.ProbeWSManNTLM
	// IDSMB1Negotiate is the probe that asks for SMB1 alone.
	IDSMB1Negotiate = "smb1-negotiate"
	// IDNetBIOSSession opens a NetBIOS session, then negotiates SMB in it.
	IDNetBIOSSession = "netbios-session"
)

// Default ports of the Windows domain services (IANA ms-wbt-server,
// kerberos, kpasswd, epmap; Microsoft's documented WinRM listeners).
const (
	portRDP       = 3389
	portKerberos  = 88
	portKpasswd   = 464
	portEPM       = 135
	portWinRM     = 5985
	portWinRMTLS  = 5986
	portRDPOldAlt = 3388
)

// ---------------------------------------------------------------------------
// NTLM NEGOTIATE ([MS-NLMP] 2.2.1.1)
// ---------------------------------------------------------------------------

// NTLM negotiate flags ([MS-NLMP] 2.2.2.5): Unicode, ask for the target's
// name, NTLM, always sign, extended session security, carry a version,
// 128-bit and 56-bit keys.
const ntlmNegotiateFlags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 |
	0x00080000 | 0x02000000 | 0x20000000 | 0x80000000

// ntlmNegotiate builds a NEGOTIATE_MESSAGE that names no domain and no
// workstation: the first message of an NTLM sign-in, which a server
// answers with its CHALLENGE_MESSAGE before any credential is asked for.
func ntlmNegotiate() []byte {
	msg := []byte("NTLMSSP\x00")
	msg = binary.LittleEndian.AppendUint32(msg, 1) // MessageType NEGOTIATE
	msg = binary.LittleEndian.AppendUint32(msg, ntlmNegotiateFlags)
	msg = append(msg, make([]byte, 16)...) // DomainNameFields, WorkstationFields
	// Version: 10.0, build 0, NTLM revision 15 ([MS-NLMP] 2.2.2.10).
	return append(msg, 10, 0, 0, 0, 0, 0, 0, 0x0F)
}

// ---------------------------------------------------------------------------
// Remote Desktop: X.224 Connection Request, then CredSSP over TLS
// ---------------------------------------------------------------------------

// RDP negotiation ([MS-RDPBCGR] 2.2.1.1 and 2.2.1.1.1): the protocols
// RaadMap offers are TLS, CredSSP and CredSSP with early user
// authorisation.
const (
	rdpRequestTLSAndCredSSP = 0x0000000B
	rdpSelectedTLS          = 0x01
	rdpSelectedCredSSP      = 0x02
	rdpSelectedCredSSPEx    = 0x08
	rdpConfirmMinBytes      = 19
	credSSPVersion          = 6
)

// rdpNegotiate sends the X.224 Connection Request every Remote Desktop
// client opens with, offering TLS and CredSSP. When the server selects
// CredSSP it then performs the TLS handshake and sends the first CredSSP
// message, an NTLM NEGOTIATE inside a TSRequest ([MS-CSSP] 2.2.1), and
// reads the server's NTLM challenge. It sends no credential and closes the
// connection there.
var rdpNegotiate = Probe{
	ID:      IDRDPNegotiate,
	Service: "ms-wbt-server",
	Spec:    "[MS-RDPBCGR] 2.2.1.1 and 2.2.1.2 (X.224 connection request and confirm); [MS-CSSP] 2.2.1 and [MS-NLMP] 2.2.1.1 (first CredSSP message)",
	Ports:   []int{portRDP, portRDPOldAlt},
	exchange: func(s *session) []byte {
		if !s.send(rdpConnectionRequest()) {
			return nil
		}
		confirm := s.read()
		if len(confirm) < rdpConfirmMinBytes || confirm[0] != 0x03 || confirm[5] != 0xD0 || confirm[11] != 0x02 {
			return confirm
		}
		selected := binary.LittleEndian.Uint32(confirm[15:19])
		if selected != rdpSelectedCredSSP && selected != rdpSelectedCredSSPEx {
			return confirm
		}
		return capBytes(append(confirm, s.credSSPChallenge()...))
	},
}

// rdpConnectionRequest builds the TPKT and X.224 Connection Request with an
// RDP Negotiation Request.
func rdpConnectionRequest() []byte {
	neg := []byte{0x01, 0x00, 0x08, 0x00}
	neg = binary.LittleEndian.AppendUint32(neg, rdpRequestTLSAndCredSSP)
	x224 := append([]byte{byte(6 + len(neg)), 0xE0, 0, 0, 0, 0, 0}, neg...)
	tpkt := []byte{0x03, 0x00}
	tpkt = binary.BigEndian.AppendUint16(tpkt, uint16(4+len(x224)))
	return append(tpkt, x224...)
}

// credSSPChallenge upgrades the session's connection to TLS and sends the
// first CredSSP message; it returns the server's answer, or nothing when
// the handshake fails.
func (s *session) credSSPChallenge() []byte {
	conn := tls.Client(s.conn, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // identification, not authentication
		MinVersion:         tls.VersionTLS10,
	})
	_ = conn.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if err := conn.HandshakeContext(s.ctx); err != nil {
		return nil
	}
	plain := s.conn
	s.conn = conn
	defer func() { s.conn = plain }()
	token := ber(0x30, ber(0xA0, ber(0x04, ntlmNegotiate())))
	request := ber(0xA0, ber(0x02, []byte{credSSPVersion}))
	request = append(request, ber(0xA1, ber(0x30, token))...)
	if !s.send(ber(0x30, request)) {
		return nil
	}
	return s.read()
}

// ---------------------------------------------------------------------------
// SMB: NEGOTIATE, then SESSION_SETUP with an NTLM NEGOTIATE
// ---------------------------------------------------------------------------

// SMB2 SESSION_SETUP constants ([MS-SMB2] 2.2.5).
const (
	smbCommandSessionSetup = 0x0001
	smbSessionSetupFixed   = 24
	smbSessionSetupSize    = 25
	smbSecurityModeSigning = 0x01
)

// SPNEGO object identifiers (RFC 4178 s4.1; [MS-NLMP] 1.9 for NTLM's).
var (
	oidSPNEGO = []byte{0x2B, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLM   = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A}
)

// smb1Negotiate sends the SMB1 NEGOTIATE request offering the one dialect
// every SMB1 server knows, "NT LM 0.12", for the servers that speak SMB1
// alone and leave an SMB2 NEGOTIATE unanswered. It is sent only to port
// 445, after smb-negotiate, so a server that speaks SMB2 is never asked.
// The server answers with the dialect it chose; nothing else is sent.
var smb1Negotiate = Probe{
	ID:       IDSMB1Negotiate,
	Service:  "smb",
	Spec:     "[MS-CIFS] 2.1.1.2 (direct TCP transport), 2.2.3.1 (header) and 2.2.4.52.1 (NEGOTIATE request)",
	Ports:    []int{portSMB},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(smb1NegotiateRequest()) {
			return nil
		}
		return s.read()
	},
}

// SMB1 header values ([MS-CIFS] 2.2.3.1).
const (
	smb1CommandNegotiate = 0x72
	// smb1Flags asks for case-insensitive, canonical path names, as every
	// client does; smb1Flags2 says the client reads long names and NT
	// status codes.
	smb1Flags  = 0x18
	smb1Flags2 = 0x4001
	// smb1NoTree is the tree identifier of a request made before any tree
	// is connected.
	smb1NoTree = 0xFFFF
)

// smb1Dialect is the dialect string offered, in the buffer format
// [MS-CIFS] 2.2.4.52.1 gives: 0x02, the name, a terminating zero.
var smb1Dialect = append([]byte{0x02}, append([]byte("NT LM 0.12"), 0x00)...)

// smb1NegotiateRequest builds the NEGOTIATE request, framed with the
// four-byte direct-TCP header.
func smb1NegotiateRequest() []byte {
	msg := []byte{0xFF, 'S', 'M', 'B', smb1CommandNegotiate}
	msg = binary.LittleEndian.AppendUint32(msg, 0) // Status
	msg = append(msg, smb1Flags)
	msg = binary.LittleEndian.AppendUint16(msg, smb1Flags2)
	msg = append(msg, make([]byte, 2+8+2)...) // PIDHigh, SecurityFeatures, Reserved
	msg = binary.LittleEndian.AppendUint16(msg, smb1NoTree)
	msg = append(msg, make([]byte, 2+2+2)...) // PIDLow, UID, MID
	msg = append(msg, 0)                      // WordCount
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(smb1Dialect)))
	msg = append(msg, smb1Dialect...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)
}

// portNetBIOSSession is the IANA port of the NetBIOS session service.
const portNetBIOSSession = 139

// NetBIOS session packet types (RFC 1002 s4.3.1).
const (
	nbSessionRequest  = 0x81
	nbPositiveSession = 0x82
)

// netbiosSession asks for a NetBIOS session on port 139 and, when the
// server grants it, speaks SMB2 in it the way the detail step on port 445
// does (see smbNTLM): the NEGOTIATE every client sends, then, when the
// server answers with an SMB2 message, a SESSION_SETUP carrying an NTLM
// NEGOTIATE with no user and no password. The server's NTLM challenge
// names its software, its computer and its domain; RaadMap closes the
// connection there, with no credential given and no sign-in completed.
// Every SMB message travels in a NetBIOS SESSION MESSAGE (RFC 1002
// s4.3.6), whose four-byte header has the same form as the direct-TCP
// header [MS-SMB2] 2.1 gives, so the requests of port 445 are sent
// unchanged. The answer is the positive session response, the NEGOTIATE
// response and the SESSION_SETUP response, in that order;
// SplitNetBIOSSession takes them apart.
var netbiosSession = Probe{
	ID:       IDNetBIOSSession,
	Service:  "netbios-ssn",
	Spec:     "RFC 1002 s4.3.2, s4.3.3 and s4.3.6 (session request, responses, session message); [MS-SMB2] 2.2.3 and 2.2.5 (NEGOTIATE, SESSION_SETUP); RFC 4178 s4.2.1 (SPNEGO); [MS-NLMP] 2.2.1.1",
	Ports:    []int{portNetBIOSSession},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(netbiosSessionRequest()) {
			return nil
		}
		answer := s.read()
		if len(answer) < nbHeaderBytes || answer[0] != nbPositiveSession || !s.send(smbNegotiateRequest()) {
			return answer
		}
		negotiated := s.read()
		answer = append(answer, negotiated...)
		if !isSMB2Message(negotiated) || !s.send(smbSessionSetupRequest()) {
			return capBytes(answer)
		}
		return capBytes(append(answer, s.read()...))
	},
}

// nbHeaderBytes is the size of every NetBIOS session packet's header (RFC
// 1002 s4.3.1) and of the direct-TCP header of SMB ([MS-SMB2] 2.1): a
// type, a byte of flags and a sixteen-bit length, which direct TCP reads
// as a type and a 24-bit length.
const nbHeaderBytes = 4

// smb2ProtocolID opens every SMB2 message header ([MS-SMB2] 2.2.1).
var smb2ProtocolID = []byte{0xFE, 'S', 'M', 'B'}

// isSMB2Message reports whether a framed answer holds an SMB2 message: a
// four-byte header, then the SMB2 protocol identifier and room for the
// rest of the 64-byte SMB2 header.
func isSMB2Message(frame []byte) bool {
	return len(frame) >= nbHeaderBytes+smbHeaderBytes && bytes.Equal(frame[nbHeaderBytes:nbHeaderBytes+len(smb2ProtocolID)], smb2ProtocolID)
}

// SplitNetBIOSSession takes apart the answer to the netbios-session probe:
// it returns the server's NEGOTIATE response and its SESSION_SETUP
// response, each with its four-byte header, so that they can be read as
// the answers to smb-negotiate and smb-ntlm are on port 445. A part the
// server did not send is empty. It reports false when the answer is not a
// positive session response (RFC 1002 s4.3.3).
func SplitNetBIOSSession(answer []byte) (negotiate, sessionSetup []byte, ok bool) {
	if len(answer) < nbHeaderBytes || answer[0] != nbPositiveSession {
		return nil, nil, false
	}
	rest := answer[nbHeaderBytes:]
	negotiate, rest = nextFrame(rest)
	sessionSetup, _ = nextFrame(rest)
	return negotiate, sessionSetup, true
}

// nextFrame cuts the first framed message off data: its four-byte header
// states the length of what follows in its last three bytes. A message cut
// short by the read limit is returned as far as it goes.
func nextFrame(data []byte) (frame, rest []byte) {
	if len(data) < nbHeaderBytes {
		return nil, nil
	}
	size := nbHeaderBytes + (int(data[1])<<16 | int(data[2])<<8 | int(data[3]))
	if size > len(data) {
		return data, nil
	}
	return data[:size], data[size:]
}

// netbiosSessionRequest builds a session request (RFC 1002 s4.3.2) from
// RaadMap to the name every SMB server answers to, "*SMBSERVER".
func netbiosSessionRequest() []byte {
	called := netbiosName("*SMBSERVER", 0x20)
	calling := netbiosName("RAADMAP", 0x00)
	msg := []byte{nbSessionRequest, 0}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(called)+len(calling)))
	msg = append(msg, called...)
	return append(msg, calling...)
}

// netbiosName encodes a NetBIOS name (RFC 1001 s14.1): the name padded with
// spaces to fifteen characters and a suffix byte, each half of each byte
// written as a letter from 'A', the whole preceded by its length and ended
// by the empty label.
func netbiosName(name string, suffix byte) []byte {
	raw := []byte(fmt.Sprintf("%-15s", name))
	raw = append(raw, suffix)
	out := []byte{byte(2 * len(raw))}
	for _, b := range raw {
		out = append(out, 'A'+b>>4, 'A'+b&0x0F)
	}
	return append(out, 0)
}

// smbNTLM opens an SMB2 session as far as the server's NTLM challenge: the
// NEGOTIATE every client sends, then a SESSION_SETUP carrying an SPNEGO
// token with an NTLM NEGOTIATE. The server answers with
// STATUS_MORE_PROCESSING_REQUIRED and its challenge; RaadMap closes the
// connection there, with no credential given and no sign-in completed.
var smbNTLM = Probe{
	ID:      IDSMBNTLM,
	Service: "microsoft-ds",
	Spec:    "[MS-SMB2] 2.2.3 and 2.2.5 (NEGOTIATE, SESSION_SETUP); RFC 4178 s4.2.1 (SPNEGO); [MS-NLMP] 2.2.1.1",
	Ports:   []int{portSMB},
	exchange: func(s *session) []byte {
		if !s.send(smbNegotiateRequest()) {
			return nil
		}
		if negotiated := s.read(); len(negotiated) < 4+smbHeaderBytes {
			return negotiated
		}
		if !s.send(smbSessionSetupRequest()) {
			return nil
		}
		return s.read()
	},
}

// smbSessionSetupRequest builds the SESSION_SETUP request with its SPNEGO
// NegTokenInit, framed with the direct-TCP header.
func smbSessionSetupRequest() []byte {
	mechTypes := ber(0xA0, ber(0x30, ber(0x06, oidNTLM)))
	mechToken := ber(0xA2, ber(0x04, ntlmNegotiate()))
	negTokenInit := ber(0xA0, ber(0x30, append(mechTypes, mechToken...)))
	token := ber(0x60, append(ber(0x06, oidSPNEGO), negTokenInit...))

	hdr := []byte{0xFE, 'S', 'M', 'B'}
	hdr = binary.LittleEndian.AppendUint16(hdr, smbHeaderBytes)
	hdr = binary.LittleEndian.AppendUint16(hdr, 0) // CreditCharge
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // Status
	hdr = binary.LittleEndian.AppendUint16(hdr, smbCommandSessionSetup)
	hdr = binary.LittleEndian.AppendUint16(hdr, smbCreditRequest)
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // Flags
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // NextCommand
	hdr = binary.LittleEndian.AppendUint64(hdr, 1) // MessageId
	hdr = append(hdr, make([]byte, smbHeaderBytes-len(hdr))...)

	req := binary.LittleEndian.AppendUint16(nil, smbSessionSetupSize)
	req = append(req, 0, smbSecurityModeSigning)   // Flags, SecurityMode
	req = binary.LittleEndian.AppendUint32(req, 0) // Capabilities
	req = binary.LittleEndian.AppendUint32(req, 0) // Channel
	req = binary.LittleEndian.AppendUint16(req, uint16(smbHeaderBytes+smbSessionSetupFixed))
	req = binary.LittleEndian.AppendUint16(req, uint16(len(token)))
	req = binary.LittleEndian.AppendUint64(req, 0) // PreviousSessionId
	msg := append(append(hdr, req...), token...)
	frame := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
	return append(frame, msg...)
}

// ---------------------------------------------------------------------------
// Kerberos: AS-REQ for a principal that does not exist (RFC 4120 s5.4.1)
// ---------------------------------------------------------------------------

// Kerberos request constants (RFC 4120 s5.4.1, s6.2 and s7.5).
const (
	krbVersion         = 5
	krbASReq           = 10
	krbNameTypeUser    = 1
	krbNameTypeService = 2
	krbEncAES256       = 18
	krbEncAES128       = 17
	krbEncRC4          = 23
	// krbProbeRealm and krbProbeUser name a realm and a user that cannot
	// exist, under the top-level domain RFC 2606 reserves, so that the KDC
	// answers with an error and issues nothing.
	krbProbeRealm = "RAADMAP.INVALID"
	krbProbeUser  = "raadmap"
	krbTill       = "20370913024805Z"
)

// kerberosASReq asks the KDC for a ticket for a user of a realm that
// cannot exist, with no pre-authentication. Every KDC answers with a
// KRB-ERROR that states its clock and the error, which shows a Kerberos
// service and, through the error's wording, often its implementation. No
// password or key is sent.
var kerberosASReq = Probe{
	ID:       IDKerberos,
	Service:  "kerberos",
	Spec:     "RFC 4120 s5.4.1 (AS-REQ), s5.9.1 (KRB-ERROR) and s7.2.2 (TCP framing)",
	Ports:    []int{portKerberos},
	HintOnly: true,
	exchange: func(s *session) []byte {
		req := kerberosASReqMessage()
		framed := binary.BigEndian.AppendUint32(nil, uint32(len(req)))
		if !s.send(append(framed, req...)) {
			return nil
		}
		return s.read()
	},
}

// kerberosASReqMessage builds the AS-REQ.
func kerberosASReqMessage() []byte {
	str := func(v string) []byte { return ber(0x1B, []byte(v)) } // GeneralString
	principal := func(kind byte, names ...string) []byte {
		var list []byte
		for _, n := range names {
			list = append(list, str(n)...)
		}
		return ber(0x30, append(ber(0xA0, ber(0x02, []byte{kind})), ber(0xA1, ber(0x30, list))...))
	}
	nonce := randomBytes(4)
	nonce[0] &= 0x7F
	body := ber(0xA0, ber(0x03, []byte{0x00, 0x40, 0x81, 0x00, 0x10})) // kdc-options: forwardable, renewable, canonicalize, renewable-ok
	body = append(body, ber(0xA1, principal(krbNameTypeUser, krbProbeUser))...)
	body = append(body, ber(0xA2, str(krbProbeRealm))...)
	body = append(body, ber(0xA3, principal(krbNameTypeService, "krbtgt", krbProbeRealm))...)
	body = append(body, ber(0xA5, ber(0x18, []byte(krbTill)))...)
	body = append(body, ber(0xA7, ber(0x02, nonce))...)
	body = append(body, ber(0xA8, ber(0x30, append(append(ber(0x02, []byte{krbEncAES256}), ber(0x02, []byte{krbEncAES128})...), ber(0x02, []byte{krbEncRC4})...)))...)
	req := ber(0xA1, ber(0x02, []byte{krbVersion}))
	req = append(req, ber(0xA2, ber(0x02, []byte{krbASReq}))...)
	req = append(req, ber(0xA4, ber(0x30, body))...)
	return ber(0x6A, ber(0x30, req))
}

// kpasswdRequest is a password-change request (RFC 3244 s2) whose two
// parts are empty: a message length of 10, protocol version 1, an AP-REQ
// length of 2, then an AP-REQ tag ([APPLICATION 14], 0x6E) with length 0
// and a KRB-PRIV tag ([APPLICATION 21], 0x75) with length 0. It carries no
// ticket, no user and no password.
var kpasswdRequest = []byte{0x00, 0x0A, 0x00, 0x01, 0x00, 0x02, 0x6E, 0x00, 0x75, 0x00}

// kpasswd sends kpasswdRequest. A password-change server cannot read a
// ticket from it and answers with an error reply (RFC 3244 s3), a
// KRB-ERROR that names its realm, which shows the service; nothing is
// changed. A request with no body at all drew no answer from the Samba
// domain controller RaadMap was tested on, which is why the two empty
// tags are sent.
var kpasswd = Probe{
	ID:       IDKpasswd,
	Service:  "kpasswd",
	Spec:     "RFC 3244 s2 and s3 (request and error reply), RFC 4120 s7.2.2 (TCP framing)",
	Ports:    []int{portKpasswd},
	HintOnly: true,
	exchange: func(s *session) []byte {
		framed := binary.BigEndian.AppendUint32(nil, uint32(len(kpasswdRequest)))
		if !s.send(append(framed, kpasswdRequest...)) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// MS-RPCE endpoint mapper: bind (C706 s12.6.4.3; [MS-RPCE] 2.2.2)
// ---------------------------------------------------------------------------

// DCE/RPC bind constants.
const (
	rpcBind         = 11
	rpcFirstAndLast = 0x03
	rpcMaxFrag      = 4280
)

// UUIDs of the endpoint mapper interface, version 3.0 (C706 Appendix L;
// [MS-RPCE] 2.2.1.2.3), and of the NDR transfer syntax, version 2 (C706
// s14), in the order their bytes are sent.
var (
	uuidEPM = []byte{0x08, 0x83, 0xAF, 0xE1, 0x1F, 0x5D, 0xC9, 0x11, 0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA}
	uuidNDR = []byte{0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60}
)

// epmBind binds to the endpoint mapper, as every RPC client does before it
// asks where an interface listens. The bind needs no sign-in, and its
// acknowledgement states the server's fragment sizes and the address the
// association is on. RaadMap then closes the connection.
var epmBind = Probe{
	ID:       IDEPM,
	Service:  "msrpc",
	Spec:     "C706 s12.6.4.3 and s12.6.4.4 (bind, bind_ack); [MS-RPCE] 2.2.1.2.3 (endpoint mapper interface)",
	Ports:    []int{portEPM},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(epmBindRequest()) {
			return nil
		}
		return s.read()
	},
}

// epmBindRequest builds the bind PDU.
func epmBindRequest() []byte {
	body := binary.LittleEndian.AppendUint16(nil, rpcMaxFrag) // max_xmit_frag
	body = binary.LittleEndian.AppendUint16(body, rpcMaxFrag) // max_recv_frag
	body = binary.LittleEndian.AppendUint32(body, 0)          // assoc_group_id
	body = append(body, 1, 0, 0, 0)                           // n_context_elem, reserved
	body = binary.LittleEndian.AppendUint16(body, 0)          // p_cont_id
	body = append(body, 1, 0)                                 // n_transfer_syn, reserved
	body = append(body, uuidEPM...)
	body = binary.LittleEndian.AppendUint32(body, 3) // version 3.0
	body = append(body, uuidNDR...)
	body = binary.LittleEndian.AppendUint32(body, 2) // version 2
	hdr := []byte{5, 0, rpcBind, rpcFirstAndLast, 0x10, 0, 0, 0}
	hdr = binary.LittleEndian.AppendUint16(hdr, uint16(16+len(body)))
	hdr = binary.LittleEndian.AppendUint16(hdr, 0) // auth_length
	hdr = binary.LittleEndian.AppendUint32(hdr, 1) // call_id
	return append(hdr, body...)
}

// ---------------------------------------------------------------------------
// WinRM: POST /wsman with an NTLM NEGOTIATE ([MS-WSMV] 2.2.9.1)
// ---------------------------------------------------------------------------

// wsmanNTLM sends WinRM's address an empty request with the first NTLM
// message in its Authorization header, the way a WinRM client starts to
// sign in. The service answers 401 with its NTLM challenge in the
// WWW-Authenticate header; no credential is sent and nothing runs.
var wsmanNTLM = Probe{
	ID:       IDWSManNTLM,
	Service:  serviceHTTP,
	Spec:     "[MS-WSMV] 2.2.9.1 (HTTP transport, Negotiate authentication); RFC 4559 s4; [MS-NLMP] 2.2.1.1",
	Ports:    []int{portWinRM, portWinRMTLS},
	HintOnly: true,
	exchange: func(s *session) []byte {
		req := fmt.Sprintf("POST /wsman HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Negotiate %s\r\n"+
			"Content-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			s.target.HostHeader, s.cfg.UserAgent, base64.StdEncoding.EncodeToString(ntlmNegotiate()))
		if !s.send([]byte(req)) {
			return nil
		}
		return s.read()
	},
}
