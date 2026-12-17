package probe

import (
	"encoding/hex"
	"fmt"
	"net/netip"
)

// Probe identifiers of the media and telephony protocols.
const (
	IDRTSPOptions   = "rtsp-options"
	IDSIPOptions    = "sip-options"
	IDUDPSIPOptions = "udp-sip-options"
)

// Default ports of the media and telephony protocols (IANA rtsp, sip).
const (
	portRTSP    = 554
	portRTSPAlt = 8554
	portSIP     = 5060
)

// rtspOptions asks an RTSP server which methods it supports, the first
// request every RTSP client sends (RFC 2326 s10.1; RFC 7826 s13.1). It
// opens no stream and needs no sign-in. The answer's Server header names
// the product.
var rtspOptions = Probe{
	ID:      IDRTSPOptions,
	Service: "rtsp",
	Spec:    "RFC 2326 s10.1 and RFC 7826 s13.1 (OPTIONS)",
	Ports:   []int{portRTSP, portRTSPAlt},
	exchange: func(s *session) []byte {
		req := fmt.Sprintf("OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: %s\r\n\r\n", s.target.HostHeader, s.cfg.UserAgent)
		if !s.send([]byte(req)) {
			return nil
		}
		return s.read()
	},
}

// sipOptions asks a SIP server what it supports with an OPTIONS request
// (RFC 3261 s11), which every SIP user agent answers outside any call and
// without a sign-in. The answer's Server or User-Agent header names the
// product.
var sipOptions = Probe{
	ID:      IDSIPOptions,
	Service: "sip",
	Spec:    "RFC 3261 s11 (OPTIONS) and s8.1.1 (request header fields)",
	Ports:   []int{portSIP},
	exchange: func(s *session) []byte {
		if !s.send(sipOptionsRequest("TCP", s.target.HostHeader, s.cfg.UserAgent)) {
			return nil
		}
		return s.read()
	},
}

// sipBranchMagic starts every branch parameter a client of RFC 3261 writes
// (RFC 3261 s8.1.1.7).
const sipBranchMagic = "z9hG4bK"

// sipOptionsRequest builds an OPTIONS request for host over transport. The
// Via header names RaadMap under the top-level domain RFC 2606 reserves,
// with the rport parameter of RFC 3581 so that a server over UDP answers to
// the address and port the request came from.
func sipOptionsRequest(transport, host, userAgent string) []byte {
	branch := sipBranchMagic + hex.EncodeToString(randomBytes(8))
	tag := hex.EncodeToString(randomBytes(4))
	callID := hex.EncodeToString(randomBytes(8)) + "@raadmap.invalid"
	return []byte(fmt.Sprintf("OPTIONS sip:%s SIP/2.0\r\n"+
		"Via: SIP/2.0/%s raadmap.invalid;branch=%s;rport\r\n"+
		"Max-Forwards: 70\r\n"+
		"To: <sip:%s>\r\n"+
		"From: <sip:raadmap@raadmap.invalid>;tag=%s\r\n"+
		"Call-ID: %s\r\n"+
		"CSeq: 1 OPTIONS\r\n"+
		"Contact: <sip:raadmap@raadmap.invalid>\r\n"+
		"Accept: application/sdp\r\n"+
		"User-Agent: %s\r\n"+
		"Content-Length: 0\r\n\r\n",
		host, transport, branch, host, tag, callID, userAgent))
}

// udpSIPOptions is the same OPTIONS request in one datagram, the transport
// most SIP servers listen on (RFC 3261 s18.1.1).
var udpSIPOptions = Datagram{
	ID: IDUDPSIPOptions, Service: "sip", Ports: []int{portSIP},
	Spec: "RFC 3261 s11 (OPTIONS) and s18.1.1 (UDP); RFC 3581 (rport)",
	Build: func(to netip.AddrPort) []byte {
		return sipOptionsRequest("UDP", to.String(), DefaultUserAgent)
	},
}
