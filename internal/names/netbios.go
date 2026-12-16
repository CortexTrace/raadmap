package names

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"strings"
)

// The NetBIOS node status request and its answer (RFC 1002 sections
// 4.2.17 and 4.2.18). The request asks a device for its whole name table;
// a Windows computer, and anything that shares files the Windows way,
// lists its computer name and its workgroup or domain there.
const (
	// netbiosPort is the NetBIOS name service port (RFC 1002 section 6).
	netbiosPort = 137
	// typeNodeStatus is the question and record type of a node status
	// (NBSTAT).
	typeNodeStatus = 0x0021
	// wildcardName is the name that asks a device for its status whatever
	// its own names are (RFC 1002 section 5.1.2.5).
	wildcardName = "*"
	// netbiosNameLen is the length of a NetBIOS name: fifteen characters
	// and a last byte that says what the name is for.
	netbiosNameLen = 16
	// encodedNameLen is a name's length once each half byte is written as
	// a letter (RFC 1001 section 14.1).
	encodedNameLen = 2 * netbiosNameLen
	// encodingBase is the letter a half byte of zero is written as.
	encodingBase = 'A'
	// nameFlagsLen is the length of the flags after each name in the
	// table, and nameEntryLen the length of a whole entry.
	nameFlagsLen = 2
	nameEntryLen = netbiosNameLen + nameFlagsLen
)

// Flags of an entry in the name table (RFC 1002 section 4.2.18).
const (
	// flagGroup marks a name a group of devices shares, such as a
	// workgroup; without it the name is one device's own.
	flagGroup = 0x8000
	// flagDeregistering and flagConflict mark a name the device is giving
	// up or that another device disputes; neither is reported.
	flagDeregistering = 0x1000
	flagConflict      = 0x0800
)

// What the last byte of a NetBIOS name says the name is for, from
// Microsoft's published protocol documentation ([MS-BRWS] section 2.1.1.1,
// "NetBIOS Suffix Definitions").
const (
	// suffixWorkstation ends the computer's own name when it is one
	// device's, and the workgroup or domain when it is a group's.
	suffixWorkstation = 0x00
	// suffixFileServer ends the name a computer shares files under.
	suffixFileServer = 0x20
)

// Printable ASCII, the only characters kept from a NetBIOS name.
const (
	firstPrintable = 0x20
	lastPrintable  = 0x7e
)

// nodeName is one entry of a device's name table.
type nodeName struct {
	// name is the first fifteen bytes, trimmed.
	name string
	// suffix is the sixteenth byte.
	suffix byte
	// flags are the entry's flags.
	flags uint16
}

// netbios asks the device for its NetBIOS name table and reports its
// computer name and its workgroup or domain. NetBIOS over TCP/IP is an
// IPv4 protocol, so an IPv6 address is not asked.
func (r *Resolver) netbios(ctx context.Context, ip netip.Addr) finding {
	if !ip.Is4() {
		return finding{}
	}
	id := uint16(rand.Uint32())
	var found finding
	q := question{
		peer:    netip.AddrPortFrom(ip, port(r.ports.netbios, netbiosPort)),
		payload: nodeStatusRequest(id), wait: r.wait(), samePort: true,
	}
	r.put(ctx, q, func(answer []byte) bool {
		table, ok := parseNodeStatus(answer, id)
		if !ok {
			return false
		}
		computer, workgroup := pickNames(table)
		found.names = distinct(found.names, computer)
		found.details.Workgroup = workgroup
		return true
	})
	return found
}

// nodeStatusRequest writes a node status request for the wildcard name.
func nodeStatusRequest(id uint16) []byte {
	message := make([]byte, headerLen, headerLen+1+encodedNameLen+1+questionTailLen)
	binary.BigEndian.PutUint16(message[0:], id)
	binary.BigEndian.PutUint16(message[4:], 1) // one question
	message = append(message, encodedNameLen)
	var name [netbiosNameLen]byte // the wildcard, then zero bytes
	copy(name[:], wildcardName)
	for _, b := range name {
		message = append(message, encodingBase+b>>4, encodingBase+b&0x0f)
	}
	message = append(message, 0) // the end of the name
	message = binary.BigEndian.AppendUint16(message, typeNodeStatus)
	return binary.BigEndian.AppendUint16(message, classInternet)
}

// parseNodeStatus reads the name table from a node status answer to the
// request with this identifier. It reports false for anything else. A
// NetBIOS name service message is laid out like a DNS message (RFC 1002
// section 4.2.1), so the same reader takes it apart.
func parseNodeStatus(message []byte, id uint16) ([]nodeName, bool) {
	records, ok := parseAnswer(message, id)
	if !ok {
		return nil, false
	}
	for _, record := range records {
		if record.kind != typeNodeStatus || record.length < 1 {
			continue
		}
		data := message[record.data : record.data+record.length]
		count := int(data[0])
		entries := data[1:]
		if count*nameEntryLen > len(entries) {
			return nil, false
		}
		table := make([]nodeName, 0, count)
		for i := range count {
			entry := entries[i*nameEntryLen : (i+1)*nameEntryLen]
			table = append(table, nodeName{
				name:   netbiosText(entry[:netbiosNameLen-1]),
				suffix: entry[netbiosNameLen-1],
				flags:  binary.BigEndian.Uint16(entry[netbiosNameLen:]),
			})
		}
		return table, true
	}
	return nil, false
}

// netbiosText turns the fifteen name bytes into text. The bytes are in
// whatever code page the device uses, which the answer does not say, so
// only printable ASCII is kept; the padding of spaces is trimmed.
func netbiosText(raw []byte) string {
	var b strings.Builder
	for _, c := range raw {
		if c >= firstPrintable && c <= lastPrintable {
			b.WriteByte(c)
		}
	}
	return cleanText(b.String())
}

// pickNames chooses the computer's name and its workgroup or domain from
// a name table. The computer's name is its own name for the workstation
// service, or failing that the one it shares files under; the workgroup
// is the group name for the workstation service.
func pickNames(table []nodeName) (computer, workgroup string) {
	var fileServer string
	for _, entry := range table {
		if entry.name == "" || entry.flags&(flagDeregistering|flagConflict) != 0 {
			continue
		}
		group := entry.flags&flagGroup != 0
		switch {
		case entry.suffix == suffixWorkstation && group && workgroup == "":
			workgroup = entry.name
		case entry.suffix == suffixWorkstation && !group && computer == "":
			computer = entry.name
		case entry.suffix == suffixFileServer && !group && fileServer == "":
			fileServer = entry.name
		}
	}
	if computer == "" {
		computer = fileServer
	}
	return computer, workgroup
}
