package fields

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Several decoders in this file read the answers of probes whose method
// follows service detectors published under the Apache License, Version
// 2.0, which THIRD_PARTY.md lists with their copyright line. They were
// rewritten from the protocols' specifications for RaadMap and changed.

// ---------------------------------------------------------------------------
// Microsoft SQL Server: PRELOGIN response ([MS-TDS] 2.2.6.5)
// ---------------------------------------------------------------------------

// TDS constants ([MS-TDS] 2.2.3.1 and 2.2.6.5).
const (
	tdsHeaderBytes    = 8
	tdsTabularResult  = 0x04
	tdsTerminator     = 0xFF
	tdsOptionBytes    = 5
	tdsOptVersion     = 0x00
	tdsOptEncryption  = 0x01
	tdsVersionBytes   = 6
	tdsMaxOptionCount = 16
)

// tdsEncryption names the ENCRYPTION option's values.
var tdsEncryption = map[byte]string{0: "off", 1: "on", 2: "not_supported", 3: "required"}

// sqlServerReleases names the SQL Server release of a major version, as
// Microsoft lists them in "Determine the version and edition of SQL
// Server" (https://learn.microsoft.com/troubleshoot/sql/releases/find-my-sql-version).
var sqlServerReleases = map[string]string{
	"9": "SQL Server 2005", "10.0": "SQL Server 2008", "10.50": "SQL Server 2008 R2",
	"11": "SQL Server 2012", "12": "SQL Server 2014", "13": "SQL Server 2016",
	"14": "SQL Server 2017", "15": "SQL Server 2019", "16": "SQL Server 2022", "17": "SQL Server 2025",
}

// decodeMSSQL reads a PRELOGIN response: the server's version and its
// stance on encryption.
func decodeMSSQL(data []byte) []string {
	if len(data) < tdsHeaderBytes+1 || data[0] != tdsTabularResult {
		return nil
	}
	body := data[tdsHeaderBytes:]
	out := []string{"mssql=prelogin"}
	for i := 0; i < tdsMaxOptionCount; i++ {
		at := i * tdsOptionBytes
		if at >= len(body) || body[at] == tdsTerminator {
			break
		}
		if at+tdsOptionBytes > len(body) {
			return nil
		}
		token := body[at]
		off := int(binary.BigEndian.Uint16(body[at+1 : at+3]))
		size := int(binary.BigEndian.Uint16(body[at+3 : at+5]))
		if off+size > len(body) {
			return nil
		}
		value := body[off : off+size]
		switch {
		case token == tdsOptVersion && size == tdsVersionBytes:
			major, minor := int(value[0]), int(value[1])
			build := binary.BigEndian.Uint16(value[2:4])
			out = append(out, fmt.Sprintf("mssql_version=%d.%d.%d", major, minor, build))
			if r, ok := sqlServerReleases[fmt.Sprintf("%d.%d", major, minor)]; ok {
				out = append(out, "mssql_release="+r)
			} else if r, ok := sqlServerReleases[strconv.Itoa(major)]; ok {
				out = append(out, "mssql_release="+r)
			}
		case token == tdsOptEncryption && size == 1:
			out = append(out, "mssql_encryption="+tdsEncryption[value[0]])
		}
	}
	if len(out) == 1 {
		return nil
	}
	return out
}

// ---------------------------------------------------------------------------
// Oracle TNS listener: Refuse, Redirect and Accept packets
// ---------------------------------------------------------------------------

// TNS packet types and the layout of a Refuse packet.
const (
	tnsHeaderBytes = 8
	tnsAccept      = 2
	tnsRefuse      = 4
	tnsRedirect    = 5
	tnsResend      = 11
)

// tnsVersionNumber finds the listener's version number in the text of a
// Refuse packet.
var tnsVersionNumber = regexp.MustCompile(`\(VSNNUM=([0-9]{1,10})\)`)

// tnsError finds the error number in the text of a Refuse packet.
var tnsError = regexp.MustCompile(`\(ERR=([0-9]{1,6})\)`)

// decodeOracle reads a TNS listener's answer to a connect packet.
func decodeOracle(data []byte) []string {
	if len(data) < tnsHeaderBytes {
		return nil
	}
	size := int(binary.BigEndian.Uint16(data[0:2]))
	if size < tnsHeaderBytes || size > len(data)+tnsHeaderBytes {
		return nil
	}
	kind := data[4]
	out := []string{}
	switch kind {
	case tnsAccept:
		out = append(out, "tns=accept")
	case tnsRefuse:
		out = append(out, "tns=refuse")
	case tnsRedirect:
		out = append(out, "tns=redirect")
	case tnsResend:
		out = append(out, "tns=resend")
	default:
		return nil
	}
	if m := tnsVersionNumber.FindSubmatch(data); m != nil {
		n, err := strconv.ParseUint(string(m[1]), 10, 32)
		if err == nil {
			out = append(out, "tns_version="+oracleVersion(uint32(n)))
		}
	}
	if m := tnsError.FindSubmatch(data); m != nil {
		out = append(out, "tns_error="+string(m[1]))
	}
	return out
}

// oracleVersion writes a TNS version number as Oracle's five-part
// release: eight bits, four, eight, four and eight.
func oracleVersion(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d.%d", n>>24, (n>>20)&0xF, (n>>12)&0xFF, (n>>8)&0xF, n&0xFF)
}

// ---------------------------------------------------------------------------
// Java Debug Wire Protocol: handshake and VirtualMachine.Version reply
// ---------------------------------------------------------------------------

// JDWP constants (Java Debug Wire Protocol, "Handshake" and "JDWP Packets").
const (
	jdwpHandshake   = "JDWP-Handshake"
	jdwpHeaderBytes = 11
	jdwpReplyFlag   = 0x80
	jdwpMaxString   = 512
)

// decodeJDWP reads the handshake the debug agent echoed and its answer to
// VirtualMachine.Version: the description, and the virtual machine's
// version and name. The handshake is the same in both directions, so it is
// the reply flag on the answer to the version command that tells an agent
// from an echo service; a command packet sent back is read as nothing.
func decodeJDWP(data []byte) []string {
	rest, ok := bytes.CutPrefix(data, []byte(jdwpHandshake))
	if !ok {
		return nil
	}
	out := []string{"jdwp=handshake"}
	if len(rest) < jdwpHeaderBytes {
		return out
	}
	if rest[8] != jdwpReplyFlag {
		// A command packet came back where an agent sends its reply: the
		// handshake is the same both ways, so this is an echo of the
		// request, not a debugger agent.
		return nil
	}
	r := rest[jdwpHeaderBytes:]
	description, r, ok := jdwpString(r)
	if !ok {
		return out
	}
	if line, _, _ := strings.Cut(description, "\n"); line != "" {
		out = append(out, "jdwp_description="+line)
	}
	if len(r) < 8 {
		return out
	}
	out = append(out, fmt.Sprintf("jdwp_version=%d.%d", int32(binary.BigEndian.Uint32(r[0:4])), int32(binary.BigEndian.Uint32(r[4:8]))))
	vmVersion, r, ok := jdwpString(r[8:])
	if !ok {
		return out
	}
	out = append(out, "jvm_version="+vmVersion)
	if vmName, _, ok := jdwpString(r); ok {
		out = append(out, "jvm_name="+vmName)
	}
	return out
}

// jdwpString reads a JDWP string: a four-byte length and UTF-8 bytes.
func jdwpString(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint32(b[0:4]))
	if n < 0 || n > jdwpMaxString || 4+n > len(b) {
		return "", nil, false
	}
	return string(b[4 : 4+n]), b[4+n:], true
}

// ---------------------------------------------------------------------------
// Java RMI: ProtocolAck (Java Object Serialization, RMI Wire Protocol s10.2)
// ---------------------------------------------------------------------------

// rmiProtocolAck is the first byte of the answer to a stream protocol
// header that the server accepts.
const rmiProtocolAck = 0x4E

// decodeRMI reads an RMI server's ProtocolAck: the host name it saw the
// client as, which says how the server sees its network.
func decodeRMI(data []byte) []string {
	if len(data) < 3 || data[0] != rmiProtocolAck {
		return nil
	}
	n := int(binary.BigEndian.Uint16(data[1:3]))
	if n == 0 || 3+n > len(data) {
		return []string{"rmi=protocol-ack"}
	}
	return []string{"rmi=protocol-ack", "rmi_client_seen_as=" + string(data[3:3+n])}
}

// ---------------------------------------------------------------------------
// ONC RPC port mapper: PMAPPROC_DUMP reply (RFC 1833 s3, RFC 5531 s9)
// ---------------------------------------------------------------------------

// ONC RPC reply layout and port mapper result.
const (
	rpcRecordMarkBytes = 4
	rpcReply           = 1
	rpcMsgAccepted     = 0
	rpcSuccess         = 0
	rpcMaxMappings     = 64
	rpcMappingBytes    = 16
	ipprotoTCP         = 6
	ipprotoUDP         = 17
)

// rpcPrograms names the programs most often registered with a port
// mapper, from the ONC RPC program number registry
// (https://www.iana.org/assignments/rpc-program-numbers).
var rpcPrograms = map[uint32]string{
	100000: "rpcbind", 100001: "rstatd", 100002: "rusersd", 100003: "nfs", 100004: "ypserv",
	100005: "mountd", 100007: "ypbind", 100011: "rquotad", 100021: "nlockmgr", 100024: "status",
	100227: "nfs_acl", 150001: "pcnfsd",
}

// decodeRPCBind reads a port mapper's list of the programs registered with
// it, each with its version, transport and port.
func decodeRPCBind(data []byte) []string {
	if len(data) < rpcRecordMarkBytes+24 {
		return nil
	}
	r := data[rpcRecordMarkBytes:]
	if binary.BigEndian.Uint32(r[4:8]) != rpcReply || binary.BigEndian.Uint32(r[8:12]) != rpcMsgAccepted {
		return nil
	}
	verfLen := int(binary.BigEndian.Uint32(r[16:20]))
	at := 20 + verfLen
	if verfLen < 0 || at+4 > len(r) || binary.BigEndian.Uint32(r[at:at+4]) != rpcSuccess {
		return nil
	}
	out := []string{"rpc=portmap"}
	r = r[at+4:]
	for i := 0; i < rpcMaxMappings && len(r) >= 4 && binary.BigEndian.Uint32(r[0:4]) == 1; i++ {
		if len(r) < 4+rpcMappingBytes {
			break
		}
		m := r[4 : 4+rpcMappingBytes]
		prog, vers := binary.BigEndian.Uint32(m[0:4]), binary.BigEndian.Uint32(m[4:8])
		proto, port := binary.BigEndian.Uint32(m[8:12]), binary.BigEndian.Uint32(m[12:16])
		transport := map[uint32]string{ipprotoTCP: "tcp", ipprotoUDP: "udp"}[proto]
		name := rpcPrograms[prog]
		if name == "" {
			name = strconv.FormatUint(uint64(prog), 10)
		}
		out = append(out, fmt.Sprintf("rpc_program=%s v%d %s %d", name, vers, transport, port))
		r = r[4+rpcMappingBytes:]
	}
	return out
}

// ---------------------------------------------------------------------------
// Modbus: Read Device Identification (Modbus Application Protocol v1.1b3
// s6.21)
// ---------------------------------------------------------------------------

// Modbus constants.
const (
	modbusHeaderBytes   = 7
	modbusEncapsulated  = 0x2B
	modbusErrorFlag     = 0x80
	modbusMEIDeviceID   = 0x0E
	modbusObjectsOffset = 6
)

// modbusObjects names the basic device identification objects.
var modbusObjects = map[byte]string{0: "vendor", 1: "product_code", 2: "revision", 3: "vendor_url", 4: "product_name", 5: "model_name"}

// decodeModbus reads a Modbus server's answer to Read Device
// Identification: its vendor, product code and revision, or the exception
// a server that does not implement the function returns.
func decodeModbus(data []byte) []string {
	if len(data) < modbusHeaderBytes+2 || binary.BigEndian.Uint16(data[2:4]) != 0 {
		return nil
	}
	pdu := data[modbusHeaderBytes:]
	switch {
	case pdu[0] == modbusEncapsulated|modbusErrorFlag:
		return []string{"modbus=exception", "modbus_exception=" + strconv.Itoa(int(pdu[1]))}
	case pdu[0] != modbusEncapsulated || pdu[1] != modbusMEIDeviceID || len(pdu) < modbusObjectsOffset+1:
		return nil
	}
	out := []string{"modbus=device-id"}
	count := int(pdu[modbusObjectsOffset])
	r := pdu[modbusObjectsOffset+1:]
	for range count {
		if len(r) < 2 || 2+int(r[1]) > len(r) {
			break
		}
		if name, ok := modbusObjects[r[0]]; ok {
			out = append(out, "modbus_"+name+"="+string(r[2:2+int(r[1])]))
		}
		r = r[2+int(r[1]):]
	}
	return out
}

// ---------------------------------------------------------------------------
// Cassandra CQL native protocol: SUPPORTED (native protocol v4 s4.2.4)
// ---------------------------------------------------------------------------

// CQL frame constants.
const (
	cqlHeaderBytes  = 9
	cqlResponseFlag = 0x80
	cqlOpError      = 0x00
	cqlOpSupported  = 0x06
	cqlMaxEntries   = 16
)

// decodeCassandra reads the answer to OPTIONS: the multimap of what the
// server supports (CQL_VERSION, COMPRESSION, PROTOCOL_VERSIONS), or the
// error a server that refuses the protocol version gives.
func decodeCassandra(data []byte) []string {
	if len(data) < cqlHeaderBytes || data[0]&cqlResponseFlag == 0 {
		return nil
	}
	body := data[cqlHeaderBytes:]
	switch data[4] {
	case cqlOpError:
		if len(body) >= 6 {
			if msg, _, ok := cqlString(body[4:]); ok {
				return []string{"cql=error", "cql_error=" + msg}
			}
		}
		return []string{"cql=error"}
	case cqlOpSupported:
	default:
		return nil
	}
	if len(body) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	r := body[2:]
	out := []string{"cql=supported"}
	for i := 0; i < n && i < cqlMaxEntries; i++ {
		key, rest, ok := cqlString(r)
		if !ok || len(rest) < 2 {
			break
		}
		count := int(binary.BigEndian.Uint16(rest[0:2]))
		rest = rest[2:]
		var values []string
		for j := 0; j < count && j < cqlMaxEntries; j++ {
			var v string
			if v, rest, ok = cqlString(rest); !ok {
				break
			}
			values = append(values, v)
		}
		out = append(out, "cql_"+strings.ToLower(key)+"="+strings.Join(values, ","))
		r = rest
	}
	return out
}

// cqlString reads a [string]: a two-byte length and UTF-8 bytes.
func cqlString(b []byte) (string, []byte, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+n > len(b) {
		return "", nil, false
	}
	return string(b[2 : 2+n]), b[2+n:], true
}

// decodeDB2 recognises a DRDA reply (DDM header: a length, the magic byte
// 0xD0 and a format byte) without reading its EBCDIC parameters.
func decodeDB2(data []byte) []string {
	if len(data) < 10 || data[2] != 0xD0 {
		return nil
	}
	return []string{"drda=reply", fmt.Sprintf("drda_codepoint=0x%04x", binary.BigEndian.Uint16(data[8:10]))}
}

// ---------------------------------------------------------------------------
// IPMI: Get Channel Authentication Capabilities over RMCP (IPMI v2.0
// s13.1.1 and s22.13)
// ---------------------------------------------------------------------------

// RMCP and IPMI constants.
const (
	rmcpVersion        = 0x06
	rmcpClassIPMI      = 0x07
	ipmiResponseOffset = 4 + 10 // RMCP header, IPMI v1.5 session header
	ipmiMessageFixed   = 7      // rqAddr, netFn, check, rsAddr, rqSeq, cmd, completion code
	ipmiCmdAuthCaps    = 0x38
	ipmiExtendedFlag   = 0x80
)

// decodeIPMI reads a baseboard management controller's answer to Get
// Channel Authentication Capabilities: whether IPMI v2.0 is supported and
// which sign-in forms the channel allows.
func decodeIPMI(data []byte) []string {
	if len(data) < ipmiResponseOffset+ipmiMessageFixed+3 || data[0] != rmcpVersion || data[3]&0x1F != rmcpClassIPMI {
		return nil
	}
	msg := data[ipmiResponseOffset:]
	if msg[5] != ipmiCmdAuthCaps || msg[6] != 0 {
		return nil
	}
	caps := msg[ipmiMessageFixed:]
	out := []string{"ipmi=auth-caps"}
	if caps[1]&ipmiExtendedFlag != 0 {
		out = append(out, "ipmi_version=2.0")
	} else {
		out = append(out, "ipmi_version=1.5")
	}
	if caps[2]&0x04 != 0 {
		out = append(out, "ipmi_null_user=enabled")
	}
	if caps[2]&0x01 != 0 {
		out = append(out, "ipmi_anonymous_login=enabled")
	}
	return out
}

// OpenVPN opcodes (openvpn ssl_pkt.h, "P_CONTROL_HARD_RESET_SERVER_V2").
const (
	openVPNOpcodeShift       = 3
	openVPNHardResetServerV2 = 8
)

// decodeOpenVPN reads the answer to a client's hard reset: a server's own
// hard reset, which only an OpenVPN server sends.
func decodeOpenVPN(data []byte) []string {
	if len(data) < 9 || data[0]>>openVPNOpcodeShift != openVPNHardResetServerV2 {
		return nil
	}
	return []string{"openvpn=hard-reset-server"}
}

// memcachedStatsKept are the statistics decodeMemcachedStats keeps, from
// the list memcached's protocol.txt gives under "General-purpose
// statistics": the build's version, the libevent release it was built
// with, its pointer size in bits, and the memory limit it was started
// with. Counters, times and the process number change from one asking to
// the next and identify nothing, so they are left out.
var memcachedStatsKept = map[string]bool{
	"version": true, "libevent": true, "pointer_size": true, "limit_maxbytes": true,
}

// memcachedMaxStatBytes bounds the value of one kept statistic.
const memcachedMaxStatBytes = 64

// decodeMemcachedStats reads memcached's answer to "stats": lines of the
// form "STAT <name> <value>", each ended by CR LF, then "END"
// (protocol.txt, "General-purpose statistics"). It reports
// "memcached=stats" for an answer that opens with a STAT line, then one
// "memcached_<name>=<value>" line for each statistic of memcachedStatsKept
// the answer states, the first time it states it.
func decodeMemcachedStats(data []byte) []string {
	const statPrefix = "STAT "
	text := string(data)
	if !strings.HasPrefix(text, statPrefix) {
		return nil
	}
	out := []string{"memcached=stats"}
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		stat, isStat := strings.CutPrefix(strings.TrimSuffix(line, "\r"), statPrefix)
		name, value, ok := strings.Cut(stat, " ")
		if !isStat || !ok || !memcachedStatsKept[name] || seen[name] || value == "" || len(value) > memcachedMaxStatBytes {
			continue
		}
		seen[name] = true
		out = append(out, "memcached_"+name+"="+value)
	}
	return out
}
