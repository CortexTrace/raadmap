// Package packet builds, sends, receives and reads the packets of the scans
// that cannot be made with an ordinary connection.
//
// It has three parts, each usable without the others:
//
//   - The headers (ipv4.go, ipv6.go, tcp.go, icmp.go, checksum.go): plain
//     functions that write an IPv4, IPv6 or TCP header into bytes and read
//     one back, with the Internet checksum of each. They touch no socket.
//     Their layouts are those of RFC 791 (IPv4), RFC 8200 (IPv6), RFC 9293
//     (TCP), RFC 792 (ICMP), RFC 4443 (ICMPv6) and RFC 1071 (the checksum).
//
//   - The exchange (exchange.go): the one place that matches a reply to the
//     probe that caused it. A scan says which flow it expects an answer on
//     and how to tell a true answer from a stray packet; every packet the
//     transport reads is offered to the exchange, which hands it to whoever
//     waits for it and drops the rest. A reset, a SYN-ACK and an ICMP error
//     that quotes the probe all arrive the same way, so a later kind of
//     scan (an ACK probe, a UDP datagram answered by an ICMP error) needs a
//     new rule for what counts as an answer and nothing else.
//
//   - The transport (transport.go and the files named for a system): the
//     sockets. Sending is the same everywhere it is offered: a raw IP
//     socket of the TCP protocol, to which the program writes a TCP segment
//     and the kernel adds the IP header and chooses the route. Receiving
//     differs by system and is described where it is written
//     (transport_linux.go, transport_bsd.go).
//
// Opening the transport is what needs privileges, and Open reports their
// absence as ErrPermission, with what the system asks for in
// PermissionHelp. Nothing here falls back to another way of scanning.
//
// Every segment sent asks the guard of the real network first
// (internal/realnet), like every other way out of the machine.
package packet
