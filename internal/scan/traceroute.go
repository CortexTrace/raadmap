package scan

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
)

// This file traces the route to each host that is up, once its ports are
// scanned (--traceroute). A probe leaves with a time to live of one, two,
// three and so on; each router that drops it when the count runs out
// answers "time exceeded in transit" (RFC 792; RFC 4443 section 3.3), and
// the host itself answers the probe as the scan showed it does. The
// answers, in order of their time to live, are the route.

// Bounds of a trace.
const (
	// maxHops is the longest route traced, the hop count most systems'
	// own route tracing stops at.
	maxHops = 30
	// hopBatch is how many hops are probed at once. A batch is sent at the
	// scan's pace, then answered or waited out together, so a route of a
	// few hops costs one wait and a long one a few.
	hopBatch = 10
	// traceWorkers is how many hosts are traced side by side.
	traceWorkers = 16
)

// routeProbe is what a trace sends to one host, chosen from what the scan
// learnt answers there.
type routeProbe struct {
	proto uint8
	port  uint16
	// flags are the control bits of a TCP probe.
	flags packet.TCPFlags
	// kind is the ICMP query of a trace by ICMP, zero otherwise.
	kind uint8
}

// routeLeads are the answers a host gave that a trace of its route can
// draw again. Each holds the first port that gave it, zero for none.
type routeLeads struct {
	// synOpen and synClosed are TCP ports that answered a SYN, with a
	// SYN-ACK and with a reset.
	synOpen, synClosed int
	// segment is a TCP port that answered a segment without SYN (an ACK,
	// or a FIN with ACK) with a reset, and segmentFlags that segment's
	// control bits.
	segment      int
	segmentFlags packet.TCPFlags
	// sctp is an SCTP port that answered an INIT, with an INIT-ACK or an
	// ABORT.
	sctp int
	// closedUDP is a UDP port the host reported closed.
	closedUDP int
	// echoed records that the host answered an echo request.
	echoed bool
}

// noteLead records what a port settled in state shows the host answers.
// flags are the control bits of the segment a TCP port was asked with;
// reason is the port's reason, which tells an IP protocol answered in its
// own protocol from one reported unreachable.
func (h *hostState) noteLead(kind portKind, port int, state portState, reason string, flags packet.TCPFlags) {
	h.mu.Lock()
	defer h.mu.Unlock()
	l := &h.leads
	first := func(lead *int, port int) {
		if *lead == 0 {
			*lead = port
		}
	}
	switch kind {
	case kindTCP:
		switch {
		case state == stateOpenFiltered || state == stateFiltered:
		case flags == packet.FlagSYN && state == stateOpen:
			first(&l.synOpen, port)
		case flags == packet.FlagSYN:
			first(&l.synClosed, port)
		case l.segment == 0:
			l.segment, l.segmentFlags = port, flags
		}
	case kindSCTP:
		if state == stateOpen || state == stateClosed {
			first(&l.sctp, port)
		}
	case kindUDP:
		if state == stateClosed {
			first(&l.closedUDP, port)
		}
	case kindProtocol:
		if state == stateOpen {
			h.leads.protocolAnswered(port, reason)
		}
	}
}

// protocolAnswered records what the IP protocol scan's probe of a protocol
// the host answered shows: an echo request answered (ICMP), an ACK
// answered with a reset (TCP), a datagram reported unreachable (UDP), an
// INIT answered (SCTP), each at the port protocolPacket sends it to.
func (l *routeLeads) protocolAnswered(proto int, reason string) {
	switch {
	case proto == packet.ProtoICMP || proto == packet.ProtoICMPv6:
		l.echoed = true
	case proto == packet.ProtoTCP && l.segment == 0:
		l.segment, l.segmentFlags = protocolTCPPort, packet.FlagACK
	case proto == packet.ProtoUDP && reason == output.ReasonPortUnreachable && l.closedUDP == 0:
		l.closedUDP = protocolUDPPort
	case proto == packet.ProtoSCTP && l.sctp == 0:
		l.sctp = protocolSCTPPort
	}
}

// routeProbeFor chooses the probe for a host from what it answered, so
// that the host is asked in a way it is known to answer and the route
// reaches it. The evidence is taken in this order, the first that the host
// gave deciding:
//
//  1. a SYN to a TCP port that answered a SYN with a SYN-ACK;
//  2. a SYN to a TCP port that answered a SYN with a reset;
//  3. the same segment again to a TCP port that answered an ACK, or a FIN
//     with ACK, with a reset: a filter may pass that segment and drop a
//     SYN, so the trace never sends a SYN to such a port;
//  4. an INIT to an SCTP port that answered an INIT;
//  5. a datagram to a UDP port the host reported closed;
//  6. an echo request, when the host answered one;
//  7. the probe of host discovery that found the host, again: a SYN, an
//     ACK or an INIT to its port, a datagram to the UDP port it reported
//     closed, a timestamp or an address mask request;
//  8. a datagram to the port IANA registers for tracing routes, which a
//     host almost never listens on.
func (h *hostState) routeProbeFor() routeProbe {
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.leads
	icmp, echo := uint8(packet.ProtoICMP), uint8(packet.ICMPv4Echo)
	if !h.target.Addr.Unmap().Is4() {
		icmp, echo = packet.ProtoICMPv6, packet.ICMPv6Echo
	}
	tcp := func(port int, flags packet.TCPFlags) routeProbe {
		return routeProbe{proto: packet.ProtoTCP, port: uint16(port), flags: flags}
	}
	switch {
	case l.synOpen != 0:
		return tcp(l.synOpen, packet.FlagSYN)
	case l.synClosed != 0:
		return tcp(l.synClosed, packet.FlagSYN)
	case l.segment != 0:
		return tcp(l.segment, l.segmentFlags)
	case l.sctp != 0:
		return routeProbe{proto: packet.ProtoSCTP, port: uint16(l.sctp)}
	case l.closedUDP != 0:
		return routeProbe{proto: packet.ProtoUDP, port: uint16(l.closedUDP)}
	case l.echoed:
		return routeProbe{proto: icmp, kind: echo}
	}
	port := h.foundPort
	switch h.foundBy {
	case output.FoundSYN, output.FoundConnection:
		if port != 0 {
			return tcp(port, packet.FlagSYN)
		}
	case output.FoundACK:
		return tcp(port, packet.FlagACK)
	case output.FoundSCTP:
		return routeProbe{proto: packet.ProtoSCTP, port: uint16(port)}
	case output.FoundUDP:
		if h.foundReason == output.ReasonPortUnreachable {
			return routeProbe{proto: packet.ProtoUDP, port: uint16(port)}
		}
	case output.FoundEcho:
		return routeProbe{proto: icmp, kind: echo}
	case output.FoundTimestamp:
		return routeProbe{proto: packet.ProtoICMP, kind: packet.ICMPv4Timestamp}
	case output.FoundMask:
		return routeProbe{proto: packet.ProtoICMP, kind: packet.ICMPv4MaskRequest}
	}
	return routeProbe{proto: packet.ProtoUDP, port: udpProbePort}
}

// avoidExcluded returns the probe of a route trace moved off a port the
// run excludes: to the next port of its transport that is not excluded
// (freePort), the same port the IP protocol scan moves to, or, when every
// port is excluded, to an echo request, which has no port.
func (h *prober) avoidExcluded(p routeProbe, dst netip.Addr) routeProbe {
	t, hasPorts := portsOfProtocol[p.proto]
	if !hasPorts || !h.excluded.Has(t, int(p.port)) {
		return p
	}
	if port, free := freePort(h.excluded, t, int(p.port)); free {
		p.port = uint16(port)
		return p
	}
	if dst.Unmap().Is4() {
		return routeProbe{proto: packet.ProtoICMP, kind: packet.ICMPv4Echo}
	}
	return routeProbe{proto: packet.ProtoICMPv6, kind: packet.ICMPv6Echo}
}

// routeOf describes the probe for the report.
func (p routeProbe) routeOf() output.Route {
	switch p.proto {
	case packet.ProtoTCP:
		probe := output.RouteSYN
		switch {
		case p.flags.Has(packet.FlagFIN):
			probe = output.RouteFINACK
		case !p.flags.Has(packet.FlagSYN):
			probe = output.RouteACK
		}
		return output.Route{Protocol: output.ProtocolTCP, Port: int(p.port), Probe: probe}
	case packet.ProtoSCTP:
		return output.Route{Protocol: output.ProtocolSCTP, Port: int(p.port), Probe: output.RouteINIT}
	case packet.ProtoUDP:
		return output.Route{Protocol: output.ProtocolUDP, Port: int(p.port), Probe: output.RouteDatagram}
	}
	probe := output.RouteEcho
	switch p.kind {
	case packet.ICMPv4Timestamp:
		probe = output.RouteTimestamp
	case packet.ICMPv4MaskRequest:
		probe = output.RouteMask
	}
	return output.Route{Protocol: output.RouteICMP, Probe: probe}
}

// hopAnswer is the answer one hop gave.
type hopAnswer struct {
	ttl   int
	reply packet.Reply
	rtt   time.Duration
}

// traceRoutes traces the route to every host of a group that is up, a few
// hosts side by side.
func (r *run) traceRoutes(live []*hostState) {
	if !r.s.cfg.Traceroute || r.s.raw == nil {
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, traceWorkers)
	for _, h := range live {
		if !h.isUp() || r.ctx.Err() != nil {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			route, err := r.traceRoute(h)
			if err != nil {
				r.s.logf(LogInfo, "Host %s: the route could not be traced: %v", h.ip, err)
				return
			}
			h.setRoute(route)
		})
	}
	wg.Wait()
}

// setRoute stores the traced route.
func (h *hostState) setRoute(route *output.Route) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.route = route
}

// traceRoute traces the route to one host: batch after batch of hops until
// the host itself answers or maxHops is reached, then once more for every
// hop before the host that gave no answer.
func (r *run) traceRoute(h *hostState) (*output.Route, error) {
	p := r.s.raw.avoidExcluded(h.routeProbeFor(), h.target.Addr)
	dst := h.target.Addr
	answers := make(map[int]hopAnswer)
	reached := 0
	for first := 1; first <= maxHops && reached == 0; first += hopBatch {
		var batch []int
		for ttl := first; ttl < first+hopBatch && ttl <= maxHops; ttl++ {
			batch = append(batch, ttl)
		}
		if err := r.probeHops(dst, p, batch, answers); err != nil {
			return nil, err
		}
		reached = reachedAt(answers, dst)
	}
	last := reached
	if last == 0 {
		for ttl := range answers {
			last = max(last, ttl)
		}
	}
	var silent []int
	for ttl := 1; ttl < last; ttl++ {
		if _, ok := answers[ttl]; !ok {
			silent = append(silent, ttl)
		}
	}
	if len(silent) > 0 {
		if err := r.probeHops(dst, p, silent, answers); err != nil {
			return nil, err
		}
	}
	route := p.routeOf()
	route.Reached = reached > 0
	for ttl := 1; ttl <= last; ttl++ {
		hop := output.Hop{TTL: ttl}
		if a, ok := answers[ttl]; ok {
			hop.IP = a.reply.From.String()
			hop.RTTMS = hopRTTMS(a.rtt)
			hop.Names = r.hopNames(a.reply.From)
		}
		route.Hops = append(route.Hops, hop)
	}
	if r.s.wants(LogDetail) {
		r.s.logf(LogDetail, "Host %s: route traced by %s, %d hop(s)%s", h.ip, route.TracedBy(), len(route.Hops),
			map[bool]string{true: ", the host answered", false: ", the host did not answer"}[route.Reached])
	}
	return &route, nil
}

// hopRTTMS is a hop's round trip in milliseconds, to the decimals every
// format gives it (output.HopRTTDecimals).
func hopRTTMS(d time.Duration) float64 {
	scale := math.Pow10(output.HopRTTDecimals)
	return math.Round(float64(d)/float64(time.Millisecond)*scale) / scale
}

// reachedAt returns the least time to live whose probe the host itself
// answered, or zero when it answered none.
func reachedAt(answers map[int]hopAnswer, dst netip.Addr) int {
	least := 0
	for ttl, a := range answers {
		if a.reply.From == dst.Unmap().WithZone("") && (least == 0 || ttl < least) {
			least = ttl
		}
	}
	return least
}

// hopNames looks up the names a hop's address resolves back to, unless the
// run asked for no reverse lookups.
func (r *run) hopNames(addr netip.Addr) []string {
	if r.s.cfg.Reverse == ReverseOff {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, r.s.cfg.ReverseTimeout)
	defer cancel()
	names, err := r.s.cfg.Resolver.LookupAddr(ctx, addr.String())
	if err != nil {
		return nil
	}
	return cleanNames(names)
}

// probeHops sends one probe for each time to live of a batch, at the
// scan's pace, and waits for their answers together: until every hop has
// answered, or the scan's timeout has passed since the last was sent.
func (r *run) probeHops(dst netip.Addr, p routeProbe, ttls []int, answers map[int]hopAnswer) error {
	h := r.s.raw
	local, err := h.transport.Local(dst)
	if err != nil {
		return err
	}
	got := make(chan hopAnswer, len(ttls))
	var stops []func()
	defer func() {
		for _, stop := range stops {
			stop()
		}
	}()
	pending := 0
	for _, ttl := range ttls {
		if err := r.s.limiter.wait(r.ctx); err != nil {
			return err
		}
		payload, flow, accept := h.hopProbe(dst, local, p, ttl)
		answer, done := h.exchange.Expect(flow, accept)
		stops = append(stops, done)
		sent := time.Now()
		if err := h.transport.SendIP(dst, p.proto, uint8(ttl), payload); err != nil {
			if errors.Is(err, context.Canceled) {
				return err
			}
			h.tracef("%s %s hop %d: not sent: %v", traceSent, packet.ProtoName(p.proto), ttl, err)
			continue
		}
		h.tracef("%s %s %s > %s ttl=%d", traceSent, packet.ProtoName(p.proto), local.Addr(), dst, ttl)
		pending++
		go func() {
			select {
			case reply := <-answer:
				got <- hopAnswer{ttl: ttl, reply: reply, rtt: reply.At.Sub(sent)}
			case <-time.After(r.s.cfg.ConnectTimeout + time.Duration(len(ttls))*time.Second/time.Duration(max(r.s.cfg.Rate, 1))):
				got <- hopAnswer{ttl: -1}
			case <-r.ctx.Done():
				got <- hopAnswer{ttl: -1}
			}
		}()
	}
	for range pending {
		a := <-got
		if a.ttl < 0 {
			continue
		}
		h.tracef("%s %s", traceReceived, a.reply.Describe(local.Addr()))
		if a.reply.Kind == packet.KindTCP && a.reply.TCP.Flags.Has(packet.FlagSYN) {
			// The port answered a SYN: tell it at once that no connection
			// will follow, as the half-open scan does.
			reset := packet.TCPHeader{SrcPort: local.Port(), DstPort: p.port, Seq: a.reply.TCP.Ack, Flags: packet.FlagRST}
			_ = h.transport.SendTCP(dst, reset.Marshal(local.Addr(), dst))
		}
		if _, known := answers[a.ttl]; !known {
			answers[a.ttl] = a
		}
	}
	return nil
}

// routeLength is the length of a trace datagram's UDP header and its data
// for one time to live: the data is ttl bytes long, so an error quoting
// the datagram's header names the hop it was sent for.
func routeLength(ttl int) uint16 {
	return uint16(packet.UDPHeaderLen + ttl)
}

// hopProbe builds the probe of one time to live, the flow its answer
// arrives on and the rule that tells that answer from the other hops'.
// Every hop's probe travels the same flow and differs in one number that
// both the host's answer and a router's error carry back: the sequence
// number of a SYN, the length of a datagram, the sequence number of an echo
// request.
func (h *prober) hopProbe(dst netip.Addr, local netip.AddrPort, p routeProbe, ttl int) ([]byte, packet.Flow, func(packet.Reply) bool) {
	me := local.Port()
	switch p.proto {
	case packet.ProtoTCP:
		seq := h.keyed(keyRoute, dst, p.port) + uint32(ttl)
		flow := packet.NewFlow(p.proto, dst, p.port, me)
		if p.flags != packet.FlagSYN {
			// A reset to a segment carrying ACK takes the number the
			// segment acknowledged as its sequence number (RFC 9293
			// section 3.10.7), and a router's error quotes the segment's
			// own: both are the hop's number.
			segment := packet.TCPHeader{SrcPort: me, DstPort: p.port, Seq: seq, Ack: seq, Flags: p.flags, Window: ackWindow}
			accept := func(r packet.Reply) bool {
				if r.Kind == packet.KindTCP {
					return r.TCP.Flags.Has(packet.FlagRST) && r.TCP.Seq == seq
				}
				return r.TCP.Seq == seq
			}
			return segment.Marshal(local.Addr(), dst), flow, accept
		}
		syn := packet.TCPHeader{SrcPort: me, DstPort: p.port, Seq: seq, Flags: packet.FlagSYN, Window: synWindow, MSS: synMSS(dst)}
		accept := func(r packet.Reply) bool {
			if r.Kind == packet.KindTCP {
				return r.TCP.Flags.Has(packet.FlagACK) && r.TCP.Ack == seq+1
			}
			return r.TCP.Seq == seq
		}
		return syn.Marshal(local.Addr(), dst), flow, accept
	case packet.ProtoSCTP:
		// An INIT's common header carries a tag of zero (RFC 9260
		// section 8.5.1), and an error need quote no more of it than its
		// ports and that tag, so each hop's INIT leaves from its own
		// port. The host's answer carries the INIT's initiate tag.
		from := me + uint16(ttl)
		tag := (h.keyed(keyRoute, dst, p.port) + uint32(ttl)) | 1
		accept := func(r packet.Reply) bool {
			if r.Kind == packet.KindSCTP {
				return r.SCTP.Tag == tag || r.SCTP.ChunkFlags&packet.SCTPFlagT != 0 && r.SCTP.Tag == 0
			}
			return true
		}
		return packet.SCTPInit(from, p.port, tag), packet.NewFlow(p.proto, dst, p.port, from), accept
	case packet.ProtoUDP:
		length := routeLength(ttl)
		datagram := packet.UDPHeader{SrcPort: me, DstPort: p.port}.Marshal(local.Addr(), dst, make([]byte, ttl))
		accept := func(r packet.Reply) bool { return r.Kind != packet.KindUDP && r.UDP.Length == length }
		return datagram, packet.NewFlow(p.proto, dst, p.port, me), accept
	}
	seq := uint16(routeSeqBase + ttl)
	q := packet.NewICMPQuery(p.kind, me, seq, time.Now())
	message := q.Marshal()
	if p.proto == packet.ProtoICMPv6 {
		message = q.MarshalV6(local.Addr(), dst)
	}
	return message, packet.NewFlow(p.proto, dst, 0, me), func(r packet.Reply) bool { return r.ICMPSeq == seq }
}

// routeSeqBase is added to the time to live to make the sequence number of
// a trace's echo request, so it is never that of a probe of host discovery,
// which carries its ICMP type.
const routeSeqBase = 0x7000
