package probe

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// This file holds the probes of databases, Java services, the RPC port
// mapper and industrial devices. Each is the first message a client of the
// protocol sends, needs no sign-in and changes nothing on the server.
//
// Several of these probes follow the method of service detectors published
// under the Apache License, Version 2.0, which THIRD_PARTY.md lists with
// their copyright line: which request to send and which field of the answer
// names the product. They were rewritten for RaadMap's probe engine and
// changed; each request was checked against the protocol's specification,
// which every probe's Spec names.

// Probe identifiers of these services.
const (
	IDMSSQLPrelogin = fields.ProbeMSSQLPrelogin
	IDOracleTNS     = fields.ProbeOracleTNS
	IDJDWP          = fields.ProbeJDWP
	IDJavaRMI       = fields.ProbeJavaRMI
	IDRPCBind       = fields.ProbeRPCBind
	IDModbus        = fields.ProbeModbus
	IDCassandra     = fields.ProbeCassandra
	IDDB2           = fields.ProbeDB2
)

// Default ports of these services (IANA ms-sql-s, ncube-lm, sunrpc,
// mbap; each product's documented default otherwise).
const (
	portMSSQL     = 1433
	portOracle    = 1521
	portJDWP      = 5005
	portJDWPAlt   = 8000
	portRMI       = 1099
	portRPCBind   = 111
	portModbus    = 502
	portCassandra = 9042
	portDB2       = 50000
)

// ---------------------------------------------------------------------------
// Microsoft SQL Server: PRELOGIN ([MS-TDS] 2.2.6.5)
// ---------------------------------------------------------------------------

// TDS PRELOGIN constants.
const (
	tdsPrelogin       = 0x12
	tdsEndOfMessage   = 0x01
	tdsHeaderBytes    = 8
	tdsOptionBytes    = 5
	tdsEncryptOff     = 0x00
	tdsDefaultInstOpt = 0x00
)

// mssqlPrelogin sends the PRELOGIN message every SQL Server client opens
// with. The server answers with its own, which states its version and
// whether it encrypts; no sign-in follows.
var mssqlPrelogin = Probe{
	ID:      IDMSSQLPrelogin,
	Service: "ms-sql-s",
	Spec:    "[MS-TDS] 2.2.6.5 (PRELOGIN) and 2.2.3.1 (packet header)",
	Ports:   []int{portMSSQL},
	exchange: func(s *session) []byte {
		if !s.send(mssqlPreloginMessage()) {
			return nil
		}
		return s.read()
	},
}

// mssqlPreloginMessage builds PRELOGIN with the VERSION, ENCRYPTION,
// INSTOPT, THREADID and MARS options.
func mssqlPreloginMessage() []byte {
	options := []struct {
		token byte
		data  []byte
	}{
		{0x00, []byte{0, 0, 0, 0, 0, 0}},  // VERSION of the client: none stated
		{0x01, []byte{tdsEncryptOff}},     // ENCRYPTION
		{0x02, []byte{tdsDefaultInstOpt}}, // INSTOPT: the default instance
		{0x03, []byte{0, 0, 0, 0}},        // THREADID
		{0x04, []byte{0}},                 // MARS off
	}
	offset := len(options)*tdsOptionBytes + 1
	var table, data []byte
	for _, o := range options {
		table = append(table, o.token)
		table = binary.BigEndian.AppendUint16(table, uint16(offset+len(data)))
		table = binary.BigEndian.AppendUint16(table, uint16(len(o.data)))
		data = append(data, o.data...)
	}
	body := append(append(table, 0xFF), data...)
	hdr := []byte{tdsPrelogin, tdsEndOfMessage}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(tdsHeaderBytes+len(body)))
	hdr = append(hdr, 0, 0, 1, 0) // SPID, PacketID, Window
	return append(hdr, body...)
}

// ---------------------------------------------------------------------------
// Oracle TNS listener: Connect
// ---------------------------------------------------------------------------

// TNS packet constants, as the ported detector sends them.
const (
	tnsConnect          = 0x01
	tnsResend           = 0x0B
	tnsHeaderBytes      = 8
	tnsConnectFixed     = 50
	tnsVersion          = 0x013C
	tnsVersionCompat    = 0x012C
	tnsSDU              = 0x8000
	tnsTDU              = 0x7FFF
	tnsNTCharacteristic = 0x7F08
	tnsMaxConnectData   = 0x0400
)

// oracleTNS sends a TNS Connect packet asking for a service that cannot
// exist. The listener refuses it, and its refusal states its version
// number; no session is opened. A listener that first asks for the packet
// again is sent it once more.
var oracleTNS = Probe{
	ID:      IDOracleTNS,
	Service: "oracle-tns",
	Spec:    "TNS Connect and Refuse packets, as the ported detector sends and reads them",
	Ports:   []int{portOracle},
	exchange: func(s *session) []byte {
		host, port, err := net.SplitHostPort(s.target.Address)
		if err != nil {
			return nil
		}
		connect := tnsConnectPacket(host, port)
		if !s.send(connect) {
			return nil
		}
		answer := s.read()
		if len(answer) >= tnsHeaderBytes && answer[4] == tnsResend && s.send(connect) {
			answer = s.read()
		}
		return answer
	},
}

// tnsConnectPacket builds a Connect packet whose connect data names
// RaadMap and a service that cannot exist.
func tnsConnectPacket(host, port string) []byte {
	data := fmt.Sprintf("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=RAADMAP.INVALID)(CID=(PROGRAM=RaadMap)(HOST=raadmap.invalid)(USER=raadmap)))(ADDRESS=(PROTOCOL=tcp)(HOST=%s)(PORT=%s)))", host, port)
	body := binary.BigEndian.AppendUint16(nil, tnsVersion)
	body = binary.BigEndian.AppendUint16(body, tnsVersionCompat)
	body = binary.BigEndian.AppendUint16(body, 0) // service options
	body = binary.BigEndian.AppendUint16(body, tnsSDU)
	body = binary.BigEndian.AppendUint16(body, tnsTDU)
	body = binary.BigEndian.AppendUint16(body, tnsNTCharacteristic)
	body = binary.BigEndian.AppendUint16(body, 0) // line turnaround
	body = binary.BigEndian.AppendUint16(body, 1) // value of 1 in hardware
	body = binary.BigEndian.AppendUint16(body, uint16(len(data)))
	body = binary.BigEndian.AppendUint16(body, tnsConnectFixed+tnsHeaderBytes)
	body = binary.BigEndian.AppendUint32(body, tnsMaxConnectData)
	body = append(body, 0, 0)                // connect flags
	body = append(body, make([]byte, 16)...) // trace items and connection ID
	body = append(body, make([]byte, tnsConnectFixed-len(body))...)
	hdr := binary.BigEndian.AppendUint16(nil, uint16(tnsHeaderBytes+len(body)+len(data)))
	hdr = append(hdr, 0, 0, tnsConnect, 0, 0, 0)
	return append(append(hdr, body...), data...)
}

// ---------------------------------------------------------------------------
// Java Debug Wire Protocol: handshake, then VirtualMachine.Version
// ---------------------------------------------------------------------------

// jdwpVersionCommand is the command packet of VirtualMachine.Version
// (command set 1, command 1): a length of 11, an ID of 1, no flags.
var jdwpVersionCommand = []byte{0, 0, 0, 11, 0, 0, 0, 1, 0, 1, 1}

// jdwpHandshake sends the handshake string every debugger opens with; a
// debug agent echoes it. RaadMap then asks the one read-only question of
// the protocol's first command set, the virtual machine's version, and
// closes the connection; it never suspends, inspects or changes the
// program.
var jdwpHandshake = Probe{
	ID:      IDJDWP,
	Service: "jdwp",
	Spec:    "Java Debug Wire Protocol: Handshake, and VirtualMachine.Version (command set 1, command 1)",
	Ports:   []int{portJDWP, portJDWPAlt},
	exchange: func(s *session) []byte {
		if !s.send([]byte("JDWP-Handshake")) {
			return nil
		}
		echo := s.read()
		if string(echo) != "JDWP-Handshake" || !s.send(jdwpVersionCommand) {
			return echo
		}
		return capBytes(append(echo, s.read()...))
	},
}

// ---------------------------------------------------------------------------
// Java RMI: stream protocol header (RMI wire protocol s10.2.1)
// ---------------------------------------------------------------------------

// javaRMI sends the header of the RMI stream protocol. An RMI registry or
// endpoint acknowledges it and states the address it saw the client at;
// RaadMap sends no call.
var javaRMI = Probe{
	ID:      IDJavaRMI,
	Service: "java-rmi",
	Spec:    "Java RMI wire protocol s10.2.1 (Out: JRMI header, StreamProtocol) and s10.2.2 (ProtocolAck)",
	Ports:   []int{portRMI},
	exchange: func(s *session) []byte {
		if !s.send([]byte{'J', 'R', 'M', 'I', 0x00, 0x02, 0x4B}) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// ONC RPC port mapper: PMAPPROC_DUMP (RFC 1833 s3)
// ---------------------------------------------------------------------------

// Port mapper call constants (RFC 5531 s9, RFC 1833 s3).
const (
	rpcCall         = 0
	rpcVersion2     = 2
	pmapProgram     = 100000
	pmapVersion2    = 2
	pmapProcDump    = 4
	rpcLastFragment = 0x80000000
)

// rpcbindDump asks the port mapper for its list of registered programs,
// the read-only call every RPC client tool makes ("rpcinfo -p"), with no
// credential.
var rpcbindDump = Probe{
	ID:       IDRPCBind,
	Service:  "rpcbind",
	Spec:     "RFC 5531 s9 (call message, AUTH_NONE) and RFC 1833 s3 (PMAPPROC_DUMP, version 2)",
	Ports:    []int{portRPCBind},
	HintOnly: true,
	exchange: func(s *session) []byte {
		call := randomBytes(4) // xid
		for _, v := range []uint32{rpcCall, rpcVersion2, pmapProgram, pmapVersion2, pmapProcDump, 0, 0, 0, 0} {
			call = binary.BigEndian.AppendUint32(call, v)
		}
		framed := binary.BigEndian.AppendUint32(nil, rpcLastFragment|uint32(len(call)))
		if !s.send(append(framed, call...)) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// Modbus: Read Device Identification (Modbus Application Protocol v1.1b3
// s6.21; Modbus Messaging on TCP/IP s3.1.3)
// ---------------------------------------------------------------------------

// modbusDeviceID asks a Modbus server for its basic device identification
// (vendor, product code, revision), a read the protocol defines for
// exactly that purpose. It reads no register and writes nothing.
var modbusDeviceID = Probe{
	ID:       IDModbus,
	Service:  "modbus",
	Spec:     "Modbus Application Protocol v1.1b3 s6.21 (function 43, MEI type 14, basic objects); Modbus Messaging on TCP/IP s3.1.3 (MBAP header)",
	Ports:    []int{portModbus},
	HintOnly: true,
	exchange: func(s *session) []byte {
		// MBAP: transaction 1, protocol 0, length 5, unit 0; PDU: 43, 14,
		// read basic identification, from object 0.
		if !s.send([]byte{0, 1, 0, 0, 0, 5, 0, 0x2B, 0x0E, 0x01, 0x00}) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// Cassandra: OPTIONS (CQL native protocol v4 s4.1.3)
// ---------------------------------------------------------------------------

// cassandraOptions sends the OPTIONS frame a CQL client opens with, which
// asks what the server supports before any STARTUP or sign-in.
var cassandraOptions = Probe{
	ID:      IDCassandra,
	Service: "cassandra",
	Spec:    "CQL binary protocol v4 s2 (frame header) and s4.1.3 (OPTIONS)",
	Ports:   []int{portCassandra},
	exchange: func(s *session) []byte {
		if !s.send([]byte{0x04, 0x00, 0x00, 0x01, 0x05, 0, 0, 0, 0}) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// IBM Db2: DRDA EXCSAT (DRDA Volume 3, EXCSAT)
// ---------------------------------------------------------------------------

// db2EXCSAT sends the Exchange Server Attributes command a DRDA client
// opens with, naming RaadMap as the external name. The server answers with
// its own attributes before any sign-in.
var db2EXCSAT = Probe{
	ID:       IDDB2,
	Service:  "ibm-db2",
	Spec:     "Open Group DRDA Volume 3, EXCSAT and EXCSATRD (DDM header 0xD0)",
	Ports:    []int{portDB2},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send(drdaEXCSAT()) {
			return nil
		}
		return s.read()
	},
}

// drdaEXCSAT builds the EXCSAT command with an external name and the
// levels of the DRDA services that DRDA level 3 lists, the external name
// in EBCDIC as DRDA requires.
func drdaEXCSAT() []byte {
	param := func(codepoint uint16, data []byte) []byte {
		p := binary.BigEndian.AppendUint16(nil, uint16(4+len(data)))
		p = binary.BigEndian.AppendUint16(p, codepoint)
		return append(p, data...)
	}
	// "RAADMAP" in EBCDIC code page 500.
	extnam := param(0x115E, []byte{0xD9, 0xC1, 0xC1, 0xC4, 0xD4, 0xC1, 0xD7})
	mgrlvl := param(0x1404, []byte{0x14, 0x03, 0x00, 0x07, 0x24, 0x07, 0x00, 0x07, 0x14, 0x74, 0x00, 0x05, 0x24, 0x0F, 0x00, 0x07, 0x14, 0x40, 0x00, 0x07})
	params := append(extnam, mgrlvl...)
	object := binary.BigEndian.AppendUint16(nil, uint16(4+len(params)))
	object = binary.BigEndian.AppendUint16(object, 0x1041) // EXCSAT
	object = append(object, params...)
	hdr := binary.BigEndian.AppendUint16(nil, uint16(6+len(object)))
	hdr = append(hdr, 0xD0, 0x01) // magic, request DSS
	hdr = binary.BigEndian.AppendUint16(hdr, 1)
	return append(hdr, object...)
}

// UDP request identifiers of these services.
const (
	IDUDPIPMI    = fields.ProbeUDPIPMI
	IDUDPOpenVPN = fields.ProbeUDPOpenVPN
)

// UDP ports of these services (IANA asf-rmcp, openvpn).
const (
	udpPortIPMI    = 623
	udpPortOpenVPN = 1194
)

// ipmiAuthCapabilities builds Get Channel Authentication Capabilities over
// RMCP, the first request every IPMI client sends to learn how it may sign
// in: RMCP header, an IPMI v1.5 session header with no session and no
// authentication, and the request for the present channel at the
// administrator level with the IPMI v2.0 capabilities asked for.
func ipmiAuthCapabilities() []byte {
	msg := []byte{0x20, 0x18, 0xC8, 0x81, 0x00, 0x38, 0x8E, 0x04}
	sum := byte(0)
	for _, b := range msg[3:] {
		sum += b
	}
	msg = append(msg, -sum)
	out := []byte{0x06, 0x00, 0xFF, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, byte(len(msg))}
	return append(out, msg...)
}

// openVPNHardReset builds a client's P_CONTROL_HARD_RESET_CLIENT_V2 with a
// fresh session ID and no acknowledgements. A server that does not demand
// a shared key for its control channel answers with its own hard reset.
func openVPNHardReset() []byte {
	out := []byte{0x38}
	out = append(out, randomBytes(8)...)
	return append(out, 0x00, 0, 0, 0, 0)
}

// The UDP requests of these services.
var (
	udpIPMI = Datagram{
		ID: IDUDPIPMI, Service: "asf-rmcp", Ports: []int{udpPortIPMI},
		Spec:  "IPMI v2.0 s13.1.1 (RMCP), s13.6 (v1.5 session header) and s22.13 (Get Channel Authentication Capabilities)",
		Build: fixed(ipmiAuthCapabilities),
	}
	udpOpenVPN = Datagram{
		ID: IDUDPOpenVPN, Service: "openvpn", Ports: []int{udpPortOpenVPN},
		Spec:  "OpenVPN control channel, P_CONTROL_HARD_RESET_CLIENT_V2, as the ported detector sends it",
		Build: fixed(openVPNHardReset),
	}
)
