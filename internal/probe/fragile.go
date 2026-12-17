package probe

import "maps"

// This file names the TCP ports where a device may misbehave when sent data
// written for another protocol: industrial controllers, which have stopped
// or faulted on a stray request, and raw printer ports, which print whatever
// arrives. Identification sends such a port only its greeting wait and the
// probes written for the port itself (see scan.Identifier.Identify), unless
// the operator asks for every probe with --probe-fragile-ports.
//
// A device on a port of its own choosing is not covered: a port is known to
// be fragile only by its number. Keep such a device out of a scan with
// --exclude-ports.

// fragilePorts maps each fragile TCP port to the protocol usually found on
// it. Most numbers are the protocol's IANA registration or, where it has
// none, the vendor's documented default. Raw printing is registered at 9100
// only; print servers with several printers answer on 9101 to 9107 by
// convention, although IANA assigns those numbers to other services, so a
// service registered there is also only waited on. docs/RESPONSIBLE_USE.md
// lists the table, and a test keeps the two equal.
var fragilePorts = map[int]string{
	102:   "ISO transport (Siemens S7)",
	502:   "Modbus",
	1089:  "Foundation Fieldbus HSE",
	1090:  "Foundation Fieldbus HSE",
	1091:  "Foundation Fieldbus HSE",
	1911:  "Niagara Fox",
	1962:  "PC WORX",
	2404:  "IEC 60870-5-104",
	2455:  "WAGO I/O system",
	4840:  "OPC UA",
	5006:  "MELSEC",
	5007:  "MELSEC",
	5094:  "HART-IP",
	9100:  "raw printing",
	9101:  "raw printing",
	9102:  "raw printing",
	9103:  "raw printing",
	9104:  "raw printing",
	9105:  "raw printing",
	9106:  "raw printing",
	9107:  "raw printing",
	9600:  "OMRON FINS",
	18245: "GE SRTP",
	20000: "DNP3",
	20547: "ProConOS",
	44818: "EtherNet/IP",
}

// fragileUDPPorts maps each fragile UDP port to the protocol usually found
// on it: the industrial and building-control protocols that run over UDP,
// each at its IANA registration (mbap, ff-annunc to ff-sm, EtherNet-IP-1,
// hart-ip, profinet-rt to profinet-cm, dnp, EtherNet-IP-2, bacnet) or,
// where it has none, the vendor's documented default (OMRON FINS, MELSEC).
// A UDP scan sends such a port the requests written for it, which for all
// of these is the datagram with nothing in it, and identification sends it
// nothing more: the off-port requests (OffPortDatagrams) are written for
// other protocols, and a controller that reads one as its own may act on
// it. --probe-fragile-ports lifts the rule here as it does for TCP.
// docs/RESPONSIBLE_USE.md lists the table, and a test keeps the two equal.
var fragileUDPPorts = map[int]string{
	502:   "Modbus",
	1089:  "Foundation Fieldbus HSE",
	1090:  "Foundation Fieldbus HSE",
	1091:  "Foundation Fieldbus HSE",
	1740:  "CODESYS gateway",
	1741:  "CODESYS gateway",
	1742:  "CODESYS gateway",
	1743:  "CODESYS gateway",
	2222:  "EtherNet/IP",
	3671:  "KNXnet/IP",
	5006:  "MELSEC",
	5007:  "MELSEC",
	5094:  "HART-IP",
	9600:  "OMRON FINS",
	20000: "DNP3",
	34962: "PROFINET",
	34963: "PROFINET",
	34964: "PROFINET",
	44818: "EtherNet/IP",
	47808: "BACnet/IP",
}

// FragileUDP reports whether port is a UDP port where only the port's own
// protocol should be spoken (see fragileUDPPorts).
func FragileUDP(port int) bool {
	_, ok := fragileUDPPorts[port]
	return ok
}

// FragileUDPPorts returns the fragile UDP ports, for documentation and
// tests.
func FragileUDPPorts() map[int]string {
	return maps.Clone(fragileUDPPorts)
}

// Fragile reports whether port is a TCP port where only the port's own
// protocol should be spoken (see fragilePorts).
func Fragile(port int) bool {
	_, ok := fragilePorts[port]
	return ok
}

// FragilePorts returns the fragile TCP ports, for documentation and tests.
func FragilePorts() map[int]string {
	out := make(map[int]string, len(fragilePorts))
	for port, protocol := range fragilePorts {
		out[port] = protocol
	}
	return out
}
