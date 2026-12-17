package fields

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
)

// This file reads the answers of three device protocols: PPTP, the remote
// access protocol of many routers and firewalls, and the identification
// questions of two industrial controller protocols, Siemens S7 over ISO on
// TCP and EtherNet/IP. Each decoder was written from the specification its
// probe's Spec names, never from another scanner's code or data.

// textField returns a fixed-width text field as a string: the bytes before
// the first NUL, with surrounding spaces taken off and the length bounded.
// Devices pad these fields with NULs or spaces, and either means "unset".
func textField(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return bounded(bytes.TrimSpace(b))
}

// ---------------------------------------------------------------------------
// PPTP: Start-Control-Connection-Reply (RFC 2637 s2.2)
// ---------------------------------------------------------------------------

// PPTP control message constants (RFC 2637 s1.4 and s2.2).
const (
	pptpReplyBytes     = 156
	pptpControlMessage = 1
	pptpMagicCookie    = 0x1A2B3C4D
	pptpStartReply     = 2
	pptpNameBytes      = 64
	pptpHostOffset     = 28
	pptpVendorOffset   = pptpHostOffset + pptpNameBytes
)

// pptpResults names the Result Code of a Start-Control-Connection-Reply
// (RFC 2637 s2.2).
var pptpResults = map[uint32]string{
	1: "success",
	2: "general-error",
	3: "channel-exists",
	4: "not-authorized",
	5: "bad-protocol-version",
}

// pptpClientOnly holds the control message types only a client (the PNS)
// sends (RFC 2637 s1.3): Start-Control-Connection-Request,
// Outgoing-Call-Request, Incoming-Call-Reply, Call-Clear-Request and
// Set-Link-Info. A server never answers with one, so an answer carrying one
// is not a server's: an echo service, for example, sends RaadMap's own
// request back.
var pptpClientOnly = map[uint16]bool{1: true, 7: true, 10: true, 12: true, 15: true}

// decodePPTP reads a PPTP server's Start-Control-Connection-Reply: whether
// it accepted the control connection, the protocol version, and the host
// name, vendor string and firmware revision the server states about
// itself. Any other control message a server sends, with the PPTP magic
// cookie, is reported by its type alone; one only a client sends is not
// read at all (pptpClientOnly).
func decodePPTP(data []byte) []string {
	if len(data) < 12 || binary.BigEndian.Uint16(data[2:4]) != pptpControlMessage ||
		binary.BigEndian.Uint32(data[4:8]) != pptpMagicCookie {
		return nil
	}
	kind := binary.BigEndian.Uint16(data[8:10])
	if pptpClientOnly[kind] {
		return nil
	}
	if kind != pptpStartReply || len(data) < pptpReplyBytes {
		return []string{"pptp=control-message", "pptp_message_type=" + strconv.Itoa(int(kind))}
	}
	version := data[12:14]
	out := []string{
		"pptp=start-control-reply",
		fmt.Sprintf("pptp_protocol_version=%d.%d", version[0], version[1]),
		"pptp_result=" + nameOr(pptpResults, uint32(data[14])),
		"pptp_framing=" + strconv.FormatUint(uint64(binary.BigEndian.Uint32(data[16:20])), 10),
		"pptp_bearer=" + strconv.FormatUint(uint64(binary.BigEndian.Uint32(data[20:24])), 10),
		"pptp_max_channels=" + strconv.Itoa(int(binary.BigEndian.Uint16(data[24:26]))),
		"pptp_firmware=" + strconv.Itoa(int(binary.BigEndian.Uint16(data[26:28]))),
	}
	if host := textField(data[pptpHostOffset : pptpHostOffset+pptpNameBytes]); host != "" {
		out = append(out, "pptp_hostname="+host)
	}
	if vendor := textField(data[pptpVendorOffset : pptpVendorOffset+pptpNameBytes]); vendor != "" {
		out = append(out, "pptp_vendor="+vendor)
	}
	return out
}

// ---------------------------------------------------------------------------
// Siemens S7 over ISO on TCP: connection confirm, communication set-up and
// two reads of the system status list
// ---------------------------------------------------------------------------

// ISO transport constants (ITU-T X.224 s13). The ISO on TCP packet header
// (tpktVersion, tpktHeaderBytes) and the connection confirm code
// (x224ConfirmCode) are the ones Remote Desktop uses, in decode_microsoft.go.
const (
	cotpCodeMask     = 0xF0
	cotpDisconnect   = 0x80
	cotpError        = 0x70
	cotpData         = 0xF0
	cotpReasonOffset = 6 // in a disconnect request, after LI, code and both references
)

// S7 communication constants, as Apache PLC4X's published protocol
// description lays them out (protocols/s7, s7.mspec).
const (
	s7ProtocolID      = 0x32
	s7AckData         = 0x03
	s7UserData        = 0x07
	s7HeaderBytes     = 10
	s7AckHeaderBytes  = 12
	s7SetupFunction   = 0xF0
	s7SetupPDUOffset  = 6
	s7CPUFunctions    = 0x12
	s7ReadSZLResponse = 0x84
	s7ReadSZL         = 0x01
	s7DataOK          = 0xFF
	s7SZLHeaderBytes  = 8
)

// System status list identifiers and record sizes RaadMap reads (Siemens,
// "System Software for S7-300/400 System and Standard Functions", SSL-IDs
// W#16#xy11 and W#16#xy1C).
const (
	szlModuleIdentification    = 0x0011
	szlComponentIdentification = 0x001C
	szlModuleRecordBytes       = 28
	szlComponentRecordBytes    = 34
	szlOrderNumberBytes        = 20
	szlVersionMarker           = 'V'
)

// szlModuleIndex names the records of the module identification list that
// RaadMap reports: the module itself, its hardware and its firmware.
const (
	szlModuleIndexModule   = 0x0001
	szlModuleIndexHardware = 0x0006
	szlModuleIndexFirmware = 0x0007
)

// szlComponents names the records of the component identification list
// RaadMap reports, by component ID: the second byte of a record's index (an
// H system's CPU puts its rack number in the first).
var szlComponents = map[byte]string{
	0x01: "s7_system_name",
	0x02: "s7_module_name",
	0x03: "s7_plant",
	0x04: "s7_copyright",
	0x05: "s7_serial",
	0x07: "s7_module_type",
	0x08: "s7_memory_card_serial",
	0x0B: "s7_location",
}

// cotpRefusals names the reasons of an ISO transport disconnect request
// sent in place of a connection confirm (ITU-T X.224 s13.5.3 e).
var cotpRefusals = map[uint32]string{
	0x00: "not-specified",
	0x01: "congestion",
	0x02: "session-not-attached",
	0x03: "address-unknown",
	0x80: "normal",
	0x81: "remote-congestion",
	0x82: "negotiation-failed",
	0x83: "duplicate-reference",
	0x84: "mismatched-references",
	0x85: "protocol-error",
	0x87: "reference-overflow",
	0x88: "refused",
	0x8A: "header-or-parameter-length-invalid",
}

// decodeS7 reads the answers of the S7 probe, which arrive one after the
// other on one connection, each in its own ISO on TCP packet: whether the
// ISO transport connection was accepted, whether S7 communication was set
// up, and what the module identification and component identification
// lists state (order number, hardware and firmware versions, module name
// and type, serial number).
func decodeS7(data []byte) []string {
	var out []string
	for len(data) >= tpktHeaderBytes+2 && data[0] == tpktVersion {
		size := int(binary.BigEndian.Uint16(data[2:4]))
		if size < tpktHeaderBytes+2 || size > len(data) {
			break
		}
		out = append(out, s7Packet(data[tpktHeaderBytes:size])...)
		data = data[size:]
	}
	return out
}

// s7Packet reads one ISO transport unit: its header, and the S7 message it
// carries when it is a data unit.
func s7Packet(tpdu []byte) []string {
	li := int(tpdu[0])
	switch tpdu[1] & cotpCodeMask {
	case x224ConfirmCode:
		return []string{"s7_transport=accepted"}
	case cotpDisconnect:
		out := []string{"s7_transport=refused"}
		if li >= cotpReasonOffset && len(tpdu) > cotpReasonOffset {
			out = append(out, "s7_transport_reason="+nameOr(cotpRefusals, uint32(tpdu[cotpReasonOffset])))
		}
		return out
	case cotpError:
		return []string{"s7_transport=error"}
	case cotpData:
		if li+1 > len(tpdu) {
			return nil
		}
		return s7Message(tpdu[li+1:])
	}
	return nil
}

// s7Message reads one S7 message: the acknowledgement of the communication
// set-up, or the reply to a read of the system status list.
func s7Message(msg []byte) []string {
	if len(msg) < s7HeaderBytes || msg[0] != s7ProtocolID {
		return nil
	}
	paramLen := int(binary.BigEndian.Uint16(msg[6:8]))
	dataLen := int(binary.BigEndian.Uint16(msg[8:10]))
	switch msg[1] {
	case s7AckData:
		if len(msg) < s7AckHeaderBytes+paramLen {
			return nil
		}
		if msg[10] != 0 || msg[11] != 0 {
			return []string{"s7=refused", fmt.Sprintf("s7_error=0x%02x%02x", msg[10], msg[11])}
		}
		param := msg[s7AckHeaderBytes : s7AckHeaderBytes+paramLen]
		if len(param) < s7SetupPDUOffset+2 || param[0] != s7SetupFunction {
			return nil
		}
		return []string{"s7=communication", "s7_pdu_length=" + strconv.Itoa(int(binary.BigEndian.Uint16(param[s7SetupPDUOffset:])))}
	case s7UserData:
		if len(msg) < s7HeaderBytes+paramLen+dataLen {
			return nil
		}
		return s7SZLReply(msg[s7HeaderBytes:s7HeaderBytes+paramLen], msg[s7HeaderBytes+paramLen:s7HeaderBytes+paramLen+dataLen])
	}
	return nil
}

// s7SZLReply reads the reply to a read of the system status list. param is
// the user data parameter, data the data part that carries the list.
func s7SZLReply(param, data []byte) []string {
	// Parameter head (3 bytes), item length, method, type and group,
	// subfunction, sequence number.
	if len(param) < 8 || param[2] != s7CPUFunctions || param[5] != s7ReadSZLResponse || param[6] != s7ReadSZL {
		return nil
	}
	if len(data) < 4 || data[0] != s7DataOK {
		return []string{"s7_szl=refused"}
	}
	list := data[4:]
	if declared := int(binary.BigEndian.Uint16(data[2:4])); declared < len(list) {
		list = list[:declared]
	}
	if len(list) < s7SZLHeaderBytes {
		return nil
	}
	id := binary.BigEndian.Uint16(list[0:2]) & 0x00FF
	recordBytes := int(binary.BigEndian.Uint16(list[4:6]))
	count := int(binary.BigEndian.Uint16(list[6:8]))
	records := list[s7SZLHeaderBytes:]
	var out []string
	for range count {
		if recordBytes < 2 || len(records) < recordBytes {
			break
		}
		record := records[:recordBytes]
		records = records[recordBytes:]
		switch {
		case id == szlModuleIdentification&0xFF && recordBytes >= szlModuleRecordBytes:
			out = append(out, szlModuleRecord(record)...)
		case id == szlComponentIdentification&0xFF && recordBytes >= szlComponentRecordBytes:
			if key, ok := szlComponents[record[1]]; ok {
				if v := textField(record[2:]); v != "" {
					out = append(out, key+"="+v)
				}
			}
		}
	}
	return out
}

// szlModuleRecord reads one record of the module identification list: the
// order number of the module, and the version of the module, its hardware
// or its firmware.
func szlModuleRecord(record []byte) []string {
	index := binary.BigEndian.Uint16(record[0:2])
	order := textField(record[2 : 2+szlOrderNumberBytes])
	version := szlVersion(record[24:26], record[26:28])
	var out []string
	switch index {
	case szlModuleIndexModule:
		if order != "" {
			out = append(out, "s7_order_number="+order)
		}
	case szlModuleIndexHardware:
		if order != "" {
			out = append(out, "s7_hardware_order_number="+order)
		}
		if version != "" {
			out = append(out, "s7_hardware_version="+version)
		}
	case szlModuleIndexFirmware:
		if version != "" {
			out = append(out, "s7_firmware_version="+version)
		}
	}
	return out
}

// szlVersion writes the version words of a module identification record.
// A firmware version is the letter V and three numbers, one in the first
// word and two in the second; a version without the letter is written as
// its two words.
func szlVersion(first, second []byte) string {
	if first[0] == szlVersionMarker {
		return fmt.Sprintf("V%d.%d.%d", first[1], second[0], second[1])
	}
	a, b := binary.BigEndian.Uint16(first), binary.BigEndian.Uint16(second)
	if a == 0 && b == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d", a, b)
}

// ---------------------------------------------------------------------------
// EtherNet/IP: ListIdentity reply (CIP Networks Library Volume 2,
// Encapsulation Protocol)
// ---------------------------------------------------------------------------

// EtherNet/IP encapsulation constants. Every number in the encapsulation
// header and the identity item is little-endian, except the socket address,
// which is in network order.
const (
	enipHeaderBytes     = 24
	enipListIdentity    = 0x0063
	enipIdentityItem    = 0x000C
	enipIdentityFixed   = 33 // up to and including the product name's length byte
	enipSocketOffset    = 2
	enipVendorOffset    = 18
	enipNameLenOffset   = 32
	enipSocketAddrBytes = 4
)

// enipDeviceTypes names the device profiles most often found on a network
// (CIP Networks Library Volume 1, Chapter 6, Device Profiles).
var enipDeviceTypes = map[uint32]string{
	0x00: "generic device",
	0x02: "AC drive",
	0x0C: "communications adapter",
	0x0E: "programmable logic controller",
	0x2B: "generic device (keyable)",
}

// decodeENIP reads an EtherNet/IP device's reply to ListIdentity: the
// identity object's vendor, device type, product code, revision, serial
// number and product name, and the address the device states for itself.
func decodeENIP(data []byte) []string {
	if len(data) < enipHeaderBytes || binary.LittleEndian.Uint16(data[0:2]) != enipListIdentity {
		return nil
	}
	if status := binary.LittleEndian.Uint32(data[8:12]); status != 0 {
		return []string{"enip=error", fmt.Sprintf("enip_status=0x%x", status)}
	}
	body := data[enipHeaderBytes:]
	if declared := int(binary.LittleEndian.Uint16(data[2:4])); declared < len(body) {
		body = body[:declared]
	}
	if len(body) < 2 {
		return nil
	}
	count := int(binary.LittleEndian.Uint16(body[0:2]))
	items := body[2:]
	for range count {
		if len(items) < 4 {
			break
		}
		kind := binary.LittleEndian.Uint16(items[0:2])
		size := int(binary.LittleEndian.Uint16(items[2:4]))
		if 4+size > len(items) {
			break
		}
		if kind == enipIdentityItem {
			return enipIdentity(items[4 : 4+size])
		}
		items = items[4+size:]
	}
	return []string{"enip=list-identity"}
}

// enipIdentity reads the CIP identity item of a ListIdentity reply.
func enipIdentity(item []byte) []string {
	if len(item) < enipIdentityFixed {
		return []string{"enip=list-identity"}
	}
	out := []string{"enip=identity"}
	socket := item[enipSocketOffset : enipSocketOffset+16]
	port := binary.BigEndian.Uint16(socket[2:4])
	addr := netip.AddrFrom4([enipSocketAddrBytes]byte(socket[4:8]))
	if !addr.IsUnspecified() {
		out = append(out, "enip_address="+netip.AddrPortFrom(addr, port).String())
	}
	id := item[enipVendorOffset:]
	deviceType := uint32(binary.LittleEndian.Uint16(id[2:4]))
	out = append(out,
		"enip_vendor_id="+strconv.Itoa(int(binary.LittleEndian.Uint16(id[0:2]))),
		"enip_device_type="+strconv.Itoa(int(deviceType)),
		"enip_product_code="+strconv.Itoa(int(binary.LittleEndian.Uint16(id[4:6]))),
		fmt.Sprintf("enip_revision=%d.%d", id[6], id[7]),
		fmt.Sprintf("enip_status=0x%04x", binary.LittleEndian.Uint16(id[8:10])),
		fmt.Sprintf("enip_serial=0x%08x", binary.LittleEndian.Uint32(id[10:14])),
	)
	if name, ok := enipDeviceTypes[deviceType]; ok {
		out = append(out, "enip_device_profile="+name)
	}
	nameLen := int(item[enipNameLenOffset])
	if enipIdentityFixed+nameLen <= len(item) {
		if name := textField(item[enipIdentityFixed : enipIdentityFixed+nameLen]); name != "" {
			out = append(out, "enip_product_name="+name)
		}
	}
	return out
}
