package probe

import (
	"encoding/binary"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// This file holds the probes of three device protocols: PPTP, the remote
// access protocol many routers and firewalls still offer, and the
// identification questions of two industrial controller protocols, Siemens
// S7 over ISO on TCP and EtherNet/IP. Each request was written from the
// specification its Spec names. Each asks the device to describe itself,
// as an engineering or inventory tool does, and none writes, starts, stops,
// uploads or downloads anything.

// Probe identifiers of these protocols.
const (
	IDPPTP = fields.ProbePPTP
	IDS7   = fields.ProbeS7
	IDENIP = fields.ProbeENIP
)

// Ports of these protocols: IANA pptp (1723), iso-tsap (102, which ISO on
// TCP uses, RFC 1006 s5) and EtherNet-IP-2 (44818, the encapsulation port
// of EtherNet/IP).
const (
	portPPTP = 1723
	portS7   = 102
	portENIP = 44818
)

// ---------------------------------------------------------------------------
// PPTP: Start-Control-Connection-Request (RFC 2637 s1.3 and s2.1)
// ---------------------------------------------------------------------------

// PPTP control message constants (RFC 2637 s1.4, s2.1 and s2.3).
const (
	pptpRequestBytes   = 156
	pptpStopBytes      = 16
	pptpControlMessage = 1
	pptpMagicCookie    = 0x1A2B3C4D
	pptpStartRequest   = 1
	pptpStartReply     = 2
	pptpStopRequest    = 3
	pptpVersion1       = 0x0100
	pptpAsyncFraming   = 1
	pptpAnalogBearer   = 1
	pptpNameBytes      = 64
	pptpSuccess        = 1
	pptpStopGeneral    = 1
	pptpResultOffset   = 14
	pptpHostName       = "raadmap.invalid"
	pptpVendorName     = "RaadMap"
)

// pptpStart opens a PPTP control connection the way every PPTP client
// does, with a Start-Control-Connection-Request naming RaadMap. The
// server's Start-Control-Connection-Reply states its protocol version,
// host name, vendor and firmware revision. When the server accepted,
// RaadMap closes the control connection at once with a
// Stop-Control-Connection-Request; no call is placed and no tunnel is set
// up. PPTP is kept to its registered port: clients, firewalls and address
// translators all expect it there.
var pptpStart = Probe{
	ID:       IDPPTP,
	Service:  "pptp",
	Spec:     "RFC 2637 s1.4 (message format), s2.1 (Start-Control-Connection-Request), s2.2 (Start-Control-Connection-Reply) and s2.3 (Stop-Control-Connection-Request)",
	Ports:    []int{portPPTP},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(pptpStartRequestMessage()) {
			return nil
		}
		answer := s.read()
		if pptpAccepted(answer) {
			s.send(pptpStopRequestMessage())
		}
		return answer
	},
}

// pptpHeader starts a PPTP control message of the given length and control
// message type: the length, the message type, the magic cookie, the control
// message type and a reserved word (RFC 2637 s1.4).
func pptpHeader(length, kind uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, length)
	b = binary.BigEndian.AppendUint16(b, pptpControlMessage)
	b = binary.BigEndian.AppendUint32(b, pptpMagicCookie)
	b = binary.BigEndian.AppendUint16(b, kind)
	return binary.BigEndian.AppendUint16(b, 0)
}

// pptpStartRequestMessage builds the Start-Control-Connection-Request of
// a client: protocol version 1.0, asynchronous framing, analogue access,
// no channels of its own (RFC 2637 s2.1 asks a client to send zero), and
// RaadMap's name as the host name and the vendor.
func pptpStartRequestMessage() []byte {
	b := pptpHeader(pptpRequestBytes, pptpStartRequest)
	b = binary.BigEndian.AppendUint16(b, pptpVersion1)
	b = binary.BigEndian.AppendUint16(b, 0) // reserved
	b = binary.BigEndian.AppendUint32(b, pptpAsyncFraming)
	b = binary.BigEndian.AppendUint32(b, pptpAnalogBearer)
	b = binary.BigEndian.AppendUint16(b, 0) // maximum channels
	b = binary.BigEndian.AppendUint16(b, 0) // firmware revision
	b = append(b, padded(pptpHostName, pptpNameBytes)...)
	return append(b, padded(pptpVendorName, pptpNameBytes)...)
}

// pptpStopRequestMessage builds the Stop-Control-Connection-Request that
// ends the control connection, with the reason "general request".
func pptpStopRequestMessage() []byte {
	b := pptpHeader(pptpStopBytes, pptpStopRequest)
	return append(b, pptpStopGeneral, 0, 0, 0)
}

// pptpAccepted reports whether an answer is a Start-Control-Connection-
// Reply that accepted the control connection.
func pptpAccepted(answer []byte) bool {
	return len(answer) > pptpResultOffset &&
		binary.BigEndian.Uint32(answer[4:8]) == pptpMagicCookie &&
		binary.BigEndian.Uint16(answer[8:10]) == pptpStartReply &&
		answer[pptpResultOffset] == pptpSuccess
}

// padded returns s in a field of n bytes, padded with NULs.
func padded(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// ---------------------------------------------------------------------------
// Siemens S7 over ISO on TCP: connection request, communication set-up,
// reads of the system status list
// ---------------------------------------------------------------------------

// ISO on TCP and ISO transport constants (RFC 1006 s6; ITU-T X.224 s13.3
// and s13.7).
const (
	tpktVersion       = 3
	tpktHeaderBytes   = 4
	cotpConnRequest   = 0xE0
	cotpConnConfirm   = 0xD0
	cotpData          = 0xF0
	cotpLastData      = 0x80
	cotpCodeMask      = 0xF0
	cotpTPDUSize      = 0xC0
	cotpCallingTSAP   = 0xC1
	cotpCalledTSAP    = 0xC2
	cotpTPDUSize1024  = 0x0A
	cotpSourceRef     = 0x0001
	cotpClass0        = 0x00
	cotpDataHeaderLen = 2
)

// TSAPs of the connection request. A Siemens transport selector is two
// bytes: the connection resource (1 for a programming device, the kind an
// engineering tool opens) and the rack and slot of the CPU (rack times 32
// plus slot). Rack 0, slot 2 is where an S7-300 or S7-400 CPU sits; a CPU
// that answers only another slot refuses the connection, which still shows
// an ISO transport service, and RaadMap does not try again.
const (
	s7CallingTSAP = 0x0100
	s7CalledTSAP  = 0x0102
)

// S7 communication constants (Apache PLC4X, protocols/s7, s7.mspec:
// S7Message, S7ParameterSetupCommunication, S7ParameterUserDataItem).
const (
	s7ProtocolID      = 0x32
	s7Job             = 0x01
	s7AckData         = 0x03
	s7UserData        = 0x07
	s7SetupFunction   = 0xF0
	s7AmQ             = 1
	s7PDULength       = 480
	s7UserDataHead    = 0x0001 // parameter type 0x00, one item
	s7CPUFunctions    = 0x12
	s7ItemLength      = 4
	s7MethodRequest   = 0x11
	s7ReadSZLRequest  = 0x44 // type 4 (request), group 4 (CPU functions)
	s7ReadSZL         = 0x01
	s7DataNone        = 0xFF // the request's return code: none
	s7OctetString     = 0x09
	s7HeaderBytes     = 10
	s7AckHeaderBytes  = 12
	s7ErrorOffset     = 10
	szlModuleIdent    = 0x0011
	szlComponentIdent = 0x001C
	szlAllRecords     = 0x0000
)

// s7Identify asks a Siemens controller to describe itself, one step at a
// time on one connection, and stops at the first step the device refuses:
//
//  1. an ISO transport connection request (RFC 1006 over ITU-T X.224);
//  2. once confirmed, the S7 communication set-up, which agrees the
//     message size;
//  3. once acknowledged without error, a read of the component
//     identification list (system and module names, serial number, plant
//     designation, module type);
//  4. once that read succeeds, a read of the module identification list
//     (order number, hardware and firmware versions).
//
// Both reads are of the system status list, the read-only diagnostic data
// every S7 CPU keeps (Siemens documents the lists for its own system
// function RDSYSST). Nothing is written, started, stopped, uploaded or
// downloaded, and no password is sent.
//
// It is not kept to port 102, because a stack on another port is found
// only this way, and on a port that is not ISO on TCP only the first,
// 22-byte connection request is ever sent: every later step needs the
// previous one confirmed. It comes last among the probes for unidentified
// ports, so on a silent port the per-port budget is usually spent first
// (see scan.Identifier.Budget); --port-budget 0 lets it run there.
var s7Identify = Probe{
	ID:      IDS7,
	Service: "s7",
	Spec: "RFC 1006 s5 and s6 (ISO on TCP); ITU-T X.224 s13.3 and s13.4 (CR and CC), s13.7 (DT); " +
		"S7 set-up communication and user data, as Apache PLC4X's protocol description lays them out (protocols/s7/s7.mspec); " +
		"Siemens \"System Software for S7-300/400 System and Standard Functions\", SSL-IDs W#16#xy11 and W#16#xy1C",
	Ports: []int{portS7},
	exchange: func(s *session) []byte {
		if !s.send(cotpConnectionRequest()) {
			return nil
		}
		answer := s.read()
		if !cotpConfirmed(answer) {
			return answer
		}
		steps := []struct {
			request []byte
			ok      func([]byte) bool
		}{
			{s7Message(s7Job, 1, s7SetupParameter(), nil), s7SetupAcknowledged},
			{s7Message(s7UserData, 2, s7ReadSZLParameter(), s7ReadSZLData(szlComponentIdent)), s7SZLAnswered},
			{s7Message(s7UserData, 3, s7ReadSZLParameter(), s7ReadSZLData(szlModuleIdent)), nil},
		}
		for _, step := range steps {
			if !s.send(step.request) {
				break
			}
			reply := s.read()
			answer = capBytes(append(answer, reply...))
			if step.ok != nil && !step.ok(reply) {
				break
			}
		}
		return answer
	},
}

// tpkt wraps an ISO transport unit in the ISO on TCP packet header
// (RFC 1006 s6): version 3, a reserved byte and the whole length.
func tpkt(tpdu []byte) []byte {
	b := []byte{tpktVersion, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(tpktHeaderBytes+len(tpdu)))
	return append(b, tpdu...)
}

// cotpConnectionRequest builds the class 0 connection request (ITU-T
// X.224 s13.3) with the largest unit size class 0 allows and the TSAPs
// above.
func cotpConnectionRequest() []byte {
	tpdu := []byte{0, cotpConnRequest, 0, 0} // length, code, destination reference
	tpdu = binary.BigEndian.AppendUint16(tpdu, cotpSourceRef)
	tpdu = append(tpdu, cotpClass0)
	tpdu = append(tpdu, cotpTPDUSize, 1, cotpTPDUSize1024)
	tpdu = append(tpdu, cotpCallingTSAP, 2)
	tpdu = binary.BigEndian.AppendUint16(tpdu, s7CallingTSAP)
	tpdu = append(tpdu, cotpCalledTSAP, 2)
	tpdu = binary.BigEndian.AppendUint16(tpdu, s7CalledTSAP)
	tpdu[0] = byte(len(tpdu) - 1) // the length indicator excludes itself
	return tpkt(tpdu)
}

// cotpConfirmed reports whether an answer is a connection confirm.
func cotpConfirmed(answer []byte) bool {
	return len(answer) >= tpktHeaderBytes+2 && answer[0] == tpktVersion &&
		answer[tpktHeaderBytes+1]&cotpCodeMask == cotpConnConfirm
}

// s7Message builds one S7 message inside an ISO transport data unit: the
// header (protocol 0x32, the message type, a reserved word, the reference
// that pairs the reply with it, and the lengths of the parameter and the
// data), then the parameter and the data.
func s7Message(kind byte, reference uint16, param, data []byte) []byte {
	msg := []byte{s7ProtocolID, kind, 0, 0}
	msg = binary.BigEndian.AppendUint16(msg, reference)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(param)))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(data)))
	msg = append(append(msg, param...), data...)
	return tpkt(append([]byte{cotpDataHeaderLen, cotpData, cotpLastData}, msg...))
}

// s7SetupParameter is the set-up communication parameter: one job at a
// time each way, and the message size RaadMap can take.
func s7SetupParameter() []byte {
	p := []byte{s7SetupFunction, 0}
	p = binary.BigEndian.AppendUint16(p, s7AmQ)
	p = binary.BigEndian.AppendUint16(p, s7AmQ)
	return binary.BigEndian.AppendUint16(p, s7PDULength)
}

// s7ReadSZLParameter is the user data parameter of a read of the system
// status list: a request, in the CPU functions group, subfunction "read
// SZL", first of its sequence.
func s7ReadSZLParameter() []byte {
	p := binary.BigEndian.AppendUint16(nil, s7UserDataHead)
	return append(p, s7CPUFunctions, s7ItemLength, s7MethodRequest, s7ReadSZLRequest, s7ReadSZL, 0)
}

// s7ReadSZLData is the data of a read of the system status list: the list
// identifier asked for and the index 0, which means every record.
func s7ReadSZLData(id uint16) []byte {
	d := []byte{s7DataNone, s7OctetString, 0, 4}
	d = binary.BigEndian.AppendUint16(d, id)
	return binary.BigEndian.AppendUint16(d, szlAllRecords)
}

// s7Payload returns the S7 message inside the first ISO on TCP data unit
// of an answer, or nil.
func s7Payload(answer []byte) []byte {
	if len(answer) < tpktHeaderBytes+3 || answer[0] != tpktVersion ||
		answer[tpktHeaderBytes+1]&cotpCodeMask != cotpData {
		return nil
	}
	start := tpktHeaderBytes + 1 + int(answer[tpktHeaderBytes])
	if start+s7HeaderBytes > len(answer) || answer[start] != s7ProtocolID {
		return nil
	}
	return answer[start:]
}

// s7SetupAcknowledged reports whether an answer acknowledges the set-up
// without an error.
func s7SetupAcknowledged(answer []byte) bool {
	msg := s7Payload(answer)
	return len(msg) >= s7AckHeaderBytes+1 && msg[1] == s7AckData &&
		msg[s7ErrorOffset] == 0 && msg[s7ErrorOffset+1] == 0 && msg[s7AckHeaderBytes] == s7SetupFunction
}

// s7SZLAnswered reports whether an answer is user data carrying a list,
// which a device sends only when it allowed the read: the data part's
// return code is 0xFF, "success".
func s7SZLAnswered(answer []byte) bool {
	msg := s7Payload(answer)
	if len(msg) < s7HeaderBytes || msg[1] != s7UserData {
		return false
	}
	at := s7HeaderBytes + int(binary.BigEndian.Uint16(msg[6:8]))
	return at < len(msg) && msg[at] == 0xFF
}

// ---------------------------------------------------------------------------
// EtherNet/IP: ListIdentity (CIP Networks Library Volume 2, Encapsulation
// Protocol)
// ---------------------------------------------------------------------------

// EtherNet/IP encapsulation constants.
const (
	enipListIdentity = 0x0063
	enipHeaderBytes  = 24
)

// enipListIdentityProbe sends the encapsulation command ListIdentity,
// which every EtherNet/IP device answers before any session is registered,
// with its identity object: vendor, device type, product code, revision,
// serial number and product name. It opens no session and sends no CIP
// request. EtherNet/IP is kept to its registered port, where every device
// listens for it.
var enipListIdentityProbe = Probe{
	ID:       IDENIP,
	Service:  "enip",
	Spec:     "ODVA CIP Networks Library Volume 2 (EtherNet/IP Adaptation of CIP), Chapter 2: encapsulation header (s2-3), ListIdentity (s2-4.2, command 0x63) and the CIP Identity item (Tables 2-4.3 and 2-4.4, type 0x0C)",
	Ports:    []int{portENIP},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(enipListIdentityMessage()) {
			return nil
		}
		return s.read()
	},
}

// enipListIdentityMessage builds the encapsulation header of ListIdentity,
// little-endian throughout: the command, a length of 0, no session, a
// status of 0, a sender context the device echoes and no options.
func enipListIdentityMessage() []byte {
	b := binary.LittleEndian.AppendUint16(nil, enipListIdentity)
	b = append(b, make([]byte, enipHeaderBytes-2)...)
	copy(b[12:20], "RaadMap\x00")
	return b
}
