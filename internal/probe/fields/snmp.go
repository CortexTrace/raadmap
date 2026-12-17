package fields

import (
	"bytes"
	"strconv"
	"strings"
)

// BER tags an SNMP message is made of (X.690 s8; RFC 3416 s3 for the PDU
// tags, which are context-specific constructed types).
const (
	berInteger     = 0x02
	berOctetString = 0x04
	berObjectID    = 0x06
	berSequence    = 0x30
	berLongForm    = 0x80
	berMaxLenBytes = 4
	// snmpPDUFirst and snmpPDULast bound the tags of the SNMP PDUs
	// (GetRequest 0xA0 to Report 0xA8).
	snmpPDUFirst = 0xA0
	snmpPDULast  = 0xA8
	// snmpScopedPDUVersion is the message version of SNMPv3, whose PDU
	// sits inside a scoped PDU (RFC 3412 s6).
	snmpVersion3 = 3
)

// The two objects RaadMap reads from an agent, from the system group
// (RFC 3418 s2): sysDescr.0 and sysObjectID.0.
const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
)

// SNMPSysDescr returns the value of sysDescr.0 in an SNMP response, the
// agent's own description of the device and its software, for example
// "Linux gateway 6.1.0-18-amd64 #1 SMP x86_64".
func SNMPSysDescr(data []byte) (string, bool) {
	for _, b := range snmpBindings(data) {
		if b.oid == oidSysDescr && b.tag == berOctetString {
			v := bytes.TrimSpace(b.value)
			return bounded(v), len(v) > 0
		}
	}
	return "", false
}

// SNMPSysObjectID returns the value of sysObjectID.0 in an SNMP response in
// dotted form, for example "1.3.6.1.4.1.8072.3.2.10": the object identifier
// the maker of the agent registered for it.
func SNMPSysObjectID(data []byte) (string, bool) {
	for _, b := range snmpBindings(data) {
		if b.oid == oidSysObjectID && b.tag == berObjectID {
			oid, ok := decodeOID(b.value)
			return oid, ok
		}
	}
	return "", false
}

// SNMPSystem returns sysObjectID.0 in dotted form followed by a space and
// sysDescr.0, the pair that together name an agent's product line and its
// build. It reports false when the response holds no sysObjectID.0; a
// response without sysDescr.0 gives the identifier alone.
func SNMPSystem(data []byte) (string, bool) {
	oid, ok := SNMPSysObjectID(data)
	if !ok {
		return "", false
	}
	if descr, ok := SNMPSysDescr(data); ok {
		return bounded([]byte(oid + " " + descr)), true
	}
	return oid, true
}

// binding is one variable binding of an SNMP PDU.
type binding struct {
	oid   string
	tag   byte
	value []byte
}

// snmpBindings returns the variable bindings of an SNMPv1 or SNMPv2c
// message, or none when data is not one.
func snmpBindings(data []byte) []binding {
	tag, msg, _, ok := berRead(data)
	if !ok || tag != berSequence {
		return nil
	}
	tag, version, rest, ok := berRead(msg)
	if !ok || tag != berInteger || len(version) != 1 || version[0] == snmpVersion3 {
		return nil
	}
	if tag, _, rest, ok = berRead(rest); !ok || tag != berOctetString {
		return nil
	}
	tag, pdu, _, ok := berRead(rest)
	if !ok || tag < snmpPDUFirst || tag > snmpPDULast {
		return nil
	}
	// request-id, error-status and error-index precede the bindings.
	for range 3 {
		if tag, _, pdu, ok = berRead(pdu); !ok || tag != berInteger {
			return nil
		}
	}
	tag, list, _, ok := berRead(pdu)
	if !ok || tag != berSequence {
		return nil
	}
	var out []binding
	for len(list) > 0 {
		var one []byte
		if tag, one, list, ok = berRead(list); !ok || tag != berSequence {
			return out
		}
		tag, name, rest, ok := berRead(one)
		if !ok || tag != berObjectID {
			return out
		}
		oid, ok := decodeOID(name)
		if !ok {
			return out
		}
		vtag, value, _, ok := berRead(rest)
		if !ok {
			return out
		}
		out = append(out, binding{oid: oid, tag: vtag, value: value})
	}
	return out
}

// berRead reads one BER element with a one-octet tag and a definite
// length, and returns its tag, its contents and what follows it.
func berRead(data []byte) (tag byte, content, rest []byte, ok bool) {
	if len(data) < 2 {
		return 0, nil, nil, false
	}
	tag = data[0]
	n := int(data[1])
	off := 2
	if n&berLongForm != 0 {
		octets := n &^ berLongForm
		if octets == 0 || octets > berMaxLenBytes || len(data) < off+octets {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range data[off : off+octets] {
			n = n<<8 | int(c)
		}
		off += octets
	}
	if n < 0 || off+n > len(data) {
		return 0, nil, nil, false
	}
	return tag, data[off : off+n], data[off+n:], true
}

// oidMaxArcs bounds how many arcs an object identifier may have.
const oidMaxArcs = 128

// decodeOID writes a BER-encoded object identifier in dotted form (X.690
// s8.19): the first octet holds the first two arcs, and every later arc is
// written in base 128 with the top bit set on all but its last octet.
func decodeOID(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	var arcs []string
	var value uint64
	first := true
	for i, c := range b {
		value = value<<7 | uint64(c&0x7F)
		if c&0x80 != 0 {
			if value > 1<<56 || i == len(b)-1 {
				return "", false
			}
			continue
		}
		if first {
			top := min(value/40, 2)
			arcs = append(arcs, strconv.FormatUint(top, 10), strconv.FormatUint(value-top*40, 10))
			first = false
		} else {
			arcs = append(arcs, strconv.FormatUint(value, 10))
		}
		if len(arcs) > oidMaxArcs {
			return "", false
		}
		value = 0
	}
	return strings.Join(arcs, "."), true
}
