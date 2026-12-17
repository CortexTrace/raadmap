package fields

import (
	"encoding/binary"
	"strings"
	"testing"
)

// pptpReply builds a Start-Control-Connection-Reply with the given result,
// firmware revision, host name and vendor (RFC 2637 s2.2).
func pptpReply(result byte, firmware uint16, host, vendor string) []byte {
	b := []byte{0, 0x9C, 0, 1, 0x1A, 0x2B, 0x3C, 0x4D, 0, 2, 0, 0, 1, 0, result, 0}
	b = binary.BigEndian.AppendUint32(b, 1)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, firmware)
	field := func(s string) []byte { f := make([]byte, 64); copy(f, s); return f }
	return append(append(b, field(host)...), field(vendor)...)
}

func TestDecodePPTP(t *testing.T) {
	got, ok := Decode(ProbePPTP, pptpReply(1, 2600, "gw.lab.example", "Example Router"))
	wantLines(t, "pptp", got, ok, "pptp=start-control-reply", "pptp_protocol_version=1.0",
		"pptp_result=success", "pptp_firmware=2600", "pptp_hostname=gw.lab.example", "pptp_vendor=Example Router")

	got, ok = Decode(ProbePPTP, pptpReply(4, 0, "", ""))
	wantLines(t, "pptp refused", got, ok, "pptp_result=not-authorized")
	if strings.Contains(got, "pptp_hostname") || strings.Contains(got, "pptp_vendor") {
		t.Errorf("empty name fields reported:\n%s", got)
	}

	if _, ok := Decode(ProbePPTP, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")); ok {
		t.Error("an HTTP answer was decoded as PPTP")
	}
}

// s7Frame wraps an S7 message in an ISO transport data unit and an ISO on
// TCP packet.
func s7Frame(msg []byte) []byte {
	b := []byte{3, 0, 0, 0, 2, 0xF0, 0x80}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)+len(msg)))
	return append(b, msg...)
}

// szlReply builds the user data reply carrying one system status list.
func szlReply(id uint16, recordBytes int, records ...[]byte) []byte {
	list := binary.BigEndian.AppendUint16(nil, id)
	list = binary.BigEndian.AppendUint16(list, 0)
	list = binary.BigEndian.AppendUint16(list, uint16(recordBytes))
	list = binary.BigEndian.AppendUint16(list, uint16(len(records)))
	for _, r := range records {
		list = append(list, r...)
	}
	data := binary.BigEndian.AppendUint16([]byte{0xFF, 0x09}, uint16(len(list)))
	data = append(data, list...)
	param := []byte{0, 1, 0x12, 8, 0x12, 0x84, 1, 1, 0, 0, 0, 0}
	msg := []byte{0x32, 0x07, 0, 0, 0, 2}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(param)))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(data)))
	return s7Frame(append(append(msg, param...), data...))
}

// componentRecord builds one 34-byte record of the component
// identification list.
func componentRecord(index uint16, text string) []byte {
	r := make([]byte, 34)
	binary.BigEndian.PutUint16(r, index)
	copy(r[2:], text)
	return r
}

// moduleRecord builds one 28-byte record of the module identification list.
func moduleRecord(index uint16, order string, first, second uint16) []byte {
	r := make([]byte, 28)
	binary.BigEndian.PutUint16(r, index)
	copy(r[2:22], order)
	binary.BigEndian.PutUint16(r[24:], first)
	binary.BigEndian.PutUint16(r[26:], second)
	return r
}

func TestDecodeS7(t *testing.T) {
	confirm := []byte{3, 0, 0, 0x0B, 6, 0xD0, 0, 1, 0, 1, 0}
	setup := s7Frame([]byte{0x32, 0x03, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0xF0, 0, 0, 1, 0, 1, 0, 0xF0})
	components := szlReply(0x001C, 34,
		componentRecord(1, "Line 3"), componentRecord(2, "CPU 315-2 PN/DP"),
		componentRecord(5, "S C-X4U421302009"), componentRecord(7, "CPU 315-2 PN/DP"))
	modules := szlReply(0x0011, 28,
		moduleRecord(1, "6ES7 315-2EH14-0AB0 ", 0, 0),
		moduleRecord(6, "6ES7 315-2EH14-0AB0 ", 0x5604, 0),
		moduleRecord(7, "", 0x5603, 0x020C))
	var answer []byte
	for _, part := range [][]byte{confirm, setup, components, modules} {
		answer = append(answer, part...)
	}
	got, ok := Decode(ProbeS7, answer)
	wantLines(t, "s7", got, ok, "s7_transport=accepted", "s7=communication", "s7_pdu_length=240",
		"s7_system_name=Line 3", "s7_module_name=CPU 315-2 PN/DP", "s7_serial=S C-X4U421302009",
		"s7_module_type=CPU 315-2 PN/DP", "s7_order_number=6ES7 315-2EH14-0AB0",
		"s7_hardware_version=V4.0.0", "s7_firmware_version=V3.2.12")

	refused := []byte{3, 0, 0, 0x0B, 6, 0x80, 0, 1, 0, 1, 0x88}
	got, ok = Decode(ProbeS7, refused)
	wantLines(t, "s7 refused", got, ok, "s7_transport=refused", "s7_transport_reason=refused")

	if _, ok := Decode(ProbeS7, []byte("SSH-2.0-OpenSSH_9.6\r\n")); ok {
		t.Error("an SSH greeting was decoded as S7")
	}
}

func TestDecodeENIP(t *testing.T) {
	item := binary.LittleEndian.AppendUint16(nil, 1) // encapsulation version
	item = append(item, 0, 2, 0xAF, 0x12, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0)
	item = binary.LittleEndian.AppendUint16(item, 1)    // vendor
	item = binary.LittleEndian.AppendUint16(item, 0x0E) // device type
	item = binary.LittleEndian.AppendUint16(item, 54)   // product code
	item = append(item, 20, 11)                         // revision
	item = binary.LittleEndian.AppendUint16(item, 0x0030)
	item = binary.LittleEndian.AppendUint32(item, 0x006C061A)
	item = append(item, 20)
	item = append(item, "1756-L61/B LOGIX5561"...)
	item = append(item, 3)
	body := binary.LittleEndian.AppendUint16(nil, 1)
	body = binary.LittleEndian.AppendUint16(body, 0x0C)
	body = binary.LittleEndian.AppendUint16(body, uint16(len(item)))
	body = append(body, item...)
	header := binary.LittleEndian.AppendUint16(nil, 0x63)
	header = binary.LittleEndian.AppendUint16(header, uint16(len(body)))
	header = append(header, make([]byte, 20)...)
	got, ok := Decode(ProbeENIP, append(header, body...))
	wantLines(t, "enip", got, ok, "enip=identity", "enip_address=192.0.2.10:44818", "enip_vendor_id=1",
		"enip_device_type=14", "enip_device_profile=programmable logic controller", "enip_product_code=54",
		"enip_revision=20.11", "enip_serial=0x006c061a", "enip_product_name=1756-L61/B LOGIX5561")

	refused := binary.LittleEndian.AppendUint16(nil, 0x63)
	refused = append(refused, make([]byte, 6)...)
	refused = binary.LittleEndian.AppendUint32(refused, 1)
	refused = append(refused, make([]byte, 12)...)
	got, ok = Decode(ProbeENIP, refused)
	wantLines(t, "enip refused", got, ok, "enip=error", "enip_status=0x1")
}
