package scan

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/cortextrace/raadmap/internal/ipproto"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/ports"
)

// This file holds the two scans of ports that are not TCP or UDP: the SCTP
// INIT scan (-sY, RFC 9260) and the IP protocol scan (-sO), which asks
// which protocols on top of IP a host speaks. Both send packets of
// RaadMap's own making through the prober, and both are paced, retried and
// counted by the engine like a TCP port.

// sctpProbe sends one SCTP INIT to a port and waits for its answer, for at
// most wait.
//
// The INIT carries a keyed initiate tag. RFC 9260 has the port answer with
// the tag in the verification tag of its reply: an INIT-ACK when something
// listens (section 5.1), an ABORT when nothing does (section 8.4, and
// section 8.5.1 for the tag). A stack that reflects the INIT's own
// verification tag of zero sets the ABORT's T bit (section 3.3.7) and is
// accepted too. An ICMP error about the INIT is matched by its flow, the
// run's own local port.
//
// An INIT-ACK costs the port nothing: it holds no state for an INIT it
// answers, everything it needs travels in the cookie of the INIT-ACK
// (section 5.1.3), so nothing is sent after it.
func (s *Scanner) sctpProbe(ctx context.Context, dst netip.Addr, port uint16, wait time.Duration) (synAnswer, error) {
	if s.raw == nil {
		return synAnswer{}, errNoTransport
	}
	h := s.raw
	local, err := h.transport.Local(dst)
	if err != nil {
		return synAnswer{}, err
	}
	tag := h.keyed(keySCTP, dst, port) | 1 // never zero, which an initiate tag may not be
	accept := func(r packet.Reply) bool {
		switch r.Kind {
		case packet.KindUnreachable:
			return true
		case packet.KindSCTP:
			reflected := r.SCTP.ChunkFlags&packet.SCTPFlagT != 0 && r.SCTP.Tag == 0
			return (r.SCTP.Chunk == packet.SCTPChunkInitAck || r.SCTP.Chunk == packet.SCTPChunkAbort) && (r.SCTP.Tag == tag || reflected)
		}
		return false
	}
	answer, done := h.exchange.Expect(packet.NewFlow(packet.ProtoSCTP, dst, port, local.Port()), accept)
	defer done()
	return h.sendAndWait(ctx, answer, local.Addr(), dst, packet.ProtoSCTP, packet.SCTPInit(local.Port(), port, tag), wait,
		fmt.Sprintf("SCTP %s > %s INIT tag=%d", local, netip.AddrPortFrom(dst, port), tag))
}

// sctpAttempt makes one attempt of the SCTP INIT scan for a port and
// classifies how it ended: an INIT-ACK makes it open, an ABORT closed, an
// ICMP unreachable report filtered, and silence after the retries
// filtered too, as for a TCP port.
func (s *Scanner) sctpAttempt(ctx context.Context, j job) outcome {
	e := s.pacer.begin()
	wait := s.waitFor(j)
	answer, err := s.sctpProbe(ctx, j.target.Addr, uint16(j.port), wait)
	out := classifySCTP(answer, err, ctx.Err() != nil)
	out.latency, out.wait = answer.latency, wait
	s.pacer.end(e, out.signal(s.cfg.ConnectTimeout))
	return out
}

// classifySCTP turns what an INIT drew into an outcome.
func classifySCTP(answer synAnswer, err error, stopped bool) outcome {
	switch {
	case err != nil, !answer.answered:
		return classifyAnswer(answer, err, stopped)
	case answer.reply.Kind == packet.KindUnreachable:
		return outcome{state: stateFiltered, reason: rejectReason(answer.reply)}
	case answer.reply.SCTP.Chunk == packet.SCTPChunkInitAck:
		return outcome{state: stateOpen, reason: output.ReasonInitAck}
	}
	return outcome{state: stateClosed, reason: output.ReasonAbort}
}

// The ports the IP protocol scan sends its probes of TCP, UDP and SCTP to.
// A TCP ACK draws a reset from any port; a datagram to a port almost
// never in use draws "port unreachable" from a host that speaks UDP; an
// INIT draws an ABORT or an INIT-ACK from a host that speaks SCTP. A port
// the run excludes is replaced by the next one it does not (freePort).
const (
	protocolTCPPort  = tcpProbePort
	protocolUDPPort  = udpProbePort
	protocolSCTPPort = tcpProbePort
)

// protocolProbe is the packet the IP protocol scan sends for one protocol,
// the flow its answer arrives on and the rule that accepts it.
type protocolProbe struct {
	payload []byte
	flow    packet.Flow
	accept  func(packet.Reply) bool
	said    string
}

// protocolPacket builds the probe of one protocol number to dst, sent from
// local. For the protocols RaadMap reads (TCP, UDP, SCTP, ICMP and ICMPv6)
// it is a whole message that a host speaking the protocol answers. Every
// other protocol is sent with nothing after the IP header: the scan then
// learns only whether the host reports the protocol unreachable.
func (h *prober) protocolPacket(dst netip.Addr, local netip.AddrPort, proto uint8) (protocolProbe, bool) {
	me := local.Port()
	anyReply := func(packet.Reply) bool { return true }
	switch {
	case proto == packet.ProtoTCP:
		port, free := freePort(h.excluded, ports.TCP, protocolTCPPort)
		if !free {
			return protocolProbe{}, false
		}
		to := uint16(port)
		seq := h.keyed(keyProtocol, dst, to)
		ack := seq ^ 0x5a5a5a5a
		segment := packet.TCPHeader{SrcPort: me, DstPort: to, Seq: seq, Ack: ack, Flags: packet.FlagACK, Window: ackWindow}
		return protocolProbe{segment.Marshal(local.Addr(), dst), packet.NewFlow(proto, dst, to, me), answersACK(seq, ack),
			fmt.Sprintf("TCP %s > %s %s", local, netip.AddrPortFrom(dst, to), segment)}, true
	case proto == packet.ProtoUDP:
		port, free := freePort(h.excluded, ports.UDP, protocolUDPPort)
		if !free {
			return protocolProbe{}, false
		}
		to := uint16(port)
		datagram := packet.UDPHeader{SrcPort: me, DstPort: to}.Marshal(local.Addr(), dst, nil)
		return protocolProbe{datagram, packet.NewFlow(proto, dst, to, me), anyReply,
			fmt.Sprintf("UDP %s > %s length=%d", local, netip.AddrPortFrom(dst, to), len(datagram))}, true
	case proto == packet.ProtoSCTP:
		port, free := freePort(h.excluded, ports.SCTP, protocolSCTPPort)
		if !free {
			return protocolProbe{}, false
		}
		to := uint16(port)
		tag := h.keyed(keyProtocol, dst, to) | 1
		return protocolProbe{packet.SCTPInit(me, to, tag), packet.NewFlow(proto, dst, to, me), anyReply,
			fmt.Sprintf("SCTP %s > %s INIT tag=%d", local, netip.AddrPortFrom(dst, to), tag)}, true
	case proto == packet.ProtoICMP && dst.Unmap().Is4():
		q := packet.NewICMPQuery(packet.ICMPv4Echo, me, uint16(keyProtocol), time.Now())
		return protocolProbe{q.Marshal(), packet.NewFlow(proto, dst, 0, me), anyReply,
			fmt.Sprintf("ICMP %s > %s echo request id=%d", local.Addr(), dst, me)}, true
	case proto == packet.ProtoICMPv6 && !dst.Unmap().Is4():
		q := packet.NewICMPQuery(packet.ICMPv6Echo, me, uint16(keyProtocol), time.Now())
		return protocolProbe{q.MarshalV6(local.Addr(), dst), packet.NewFlow(proto, dst, 0, me), anyReply,
			fmt.Sprintf("ICMPv6 %s > %s echo request id=%d", local.Addr(), dst, me)}, true
	}
	return protocolProbe{nil, packet.NewFlow(proto, dst, 0, 0), anyReply, fmt.Sprintf("%s %s > %s", packet.ProtoName(proto), local.Addr(), dst)}, true
}

// protocolAttempt makes one attempt of the IP protocol scan for a protocol
// number and classifies how it ended.
func (s *Scanner) protocolAttempt(ctx context.Context, j job) outcome {
	if s.raw == nil {
		return outcome{unsent: true}
	}
	h := s.raw
	dst, proto := j.target.Addr, uint8(j.port)
	local, err := h.transport.Local(dst)
	if err != nil {
		return outcome{unsent: true}
	}
	pp, sendable := h.protocolPacket(dst, local, proto)
	if !sendable {
		// Every port of the protocol is excluded (--exclude-ports).
		return outcome{unsent: true}
	}
	answer, done := h.exchange.Expect(pp.flow, pp.accept)
	defer done()
	e := s.pacer.begin()
	wait := s.waitFor(j)
	got, err := h.sendAndWait(ctx, answer, local.Addr(), dst, proto, pp.payload, wait, pp.said)
	out := classifyProtocol(proto, got, err, ctx.Err() != nil)
	out.latency, out.wait = got.latency, wait
	s.pacer.end(e, out.signal(s.cfg.ConnectTimeout))
	return out
}

// classifyProtocol turns what the probe of one IP protocol drew into an
// outcome:
//
//   - open: the host answered in the protocol, or, for UDP, reported that
//     nothing listens on the port (only a host that speaks UDP says that).
//   - closed: the host reported the protocol unreachable (ICMP code 2 in
//     IPv4, RFC 792; in IPv6 a parameter problem about an unrecognised
//     next header, RFC 4443 section 3.4).
//   - filtered: another unreachable report, from the host or a router.
//   - open|filtered: nothing came back. Most protocols answer nothing to a
//     packet that carries nothing, so silence is what a protocol the host
//     speaks and a filter both look like.
//
// A packet this machine could not send (a system that refuses a raw
// socket of the protocol, say) leaves the protocol untested.
func classifyProtocol(proto uint8, answer synAnswer, err error, stopped bool) outcome {
	switch {
	case err != nil:
		if out := classify(err, stopped); out.local || out.aborted {
			return out
		}
		return outcome{unsent: true}
	case !answer.answered && stopped:
		return outcome{aborted: true}
	case !answer.answered:
		return outcome{state: stateOpenFiltered, reason: output.ReasonNoAnswer}
	}
	r := answer.reply
	if r.Kind != packet.KindUnreachable {
		return outcome{state: stateOpen, reason: output.ReasonProtocolResponse}
	}
	v4 := r.Flow.Remote.Addr().Is4()
	switch {
	case v4 && r.ICMPCode == packet.CodeProtocolUnreachable,
		!v4 && r.ICMPType == packet.ICMPv6ParamProblem && r.ICMPCode == packet.CodeUnrecognisedNextHeader:
		return outcome{state: stateClosed, reason: output.ReasonProtocolUnreachable, icmpReport: true}
	case proto == packet.ProtoUDP && (v4 && r.ICMPCode == packet.CodePortUnreachable || !v4 && r.ICMPCode == packet.CodeV6PortUnreachable):
		return outcome{state: stateOpen, reason: output.ReasonPortUnreachable, icmpReport: true}
	}
	return outcome{state: stateFiltered, reason: rejectReason(r), icmpReport: true}
}

// protocolService is the service an IP protocol's record names: the
// protocol's keyword in the IANA registry, or ServiceUnknown for a number
// the registry gives none.
func protocolService(n int) string {
	if name := ipproto.Name(n); name != "" {
		return name
	}
	return output.ServiceUnknown
}

// serviceOf is the service of the record of a port that is not open: the
// protocol's name for an IP protocol, ServiceUnknown for any port.
func serviceOf(j job) string {
	if j.kind == kindProtocol {
		return protocolService(j.port)
	}
	return output.ServiceUnknown
}
