package scan

import (
	"context"
	"fmt"
	"iter"
	"net/netip"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/probe"
)

// This file is host discovery by packet: the methods beside a connection
// to a port (-PS) that find out whether a host is there. Each sends every
// target one probe of its kind (one to each of its ports, for those that
// have ports) and takes the host to be up when the host itself answers.

// ProbeKind is one method of host discovery by packet.
type ProbeKind int

// The methods.
const (
	// ProbeACK sends a TCP ACK to each port (-PA). Every TCP port of a
	// host answers it with a reset, open or closed, so it finds a host
	// whose filter lets ACKs through and drops connection attempts.
	ProbeACK ProbeKind = iota
	// ProbeUDP sends each port a UDP datagram (-PU), through an ordinary
	// socket that needs no special privileges: the request written for
	// the port, or an empty datagram. An answer, or a report from the host
	// that nothing listens there, shows the host.
	ProbeUDP
	// ProbeSCTP sends each port an SCTP INIT (-PY). An INIT-ACK or an
	// ABORT shows the host.
	ProbeSCTP
	// ProbeEcho sends an ICMP echo request (-PE), to every target that
	// local network discovery does not already send one to.
	ProbeEcho
	// ProbeTimestamp sends an ICMP timestamp request (-PP), IPv4 only.
	ProbeTimestamp
	// ProbeMask sends an ICMP address mask request (-PM), IPv4 only.
	ProbeMask
)

// DefaultProbePort is the port a method that takes ports uses when none is
// named: 80 for the ACK and the SCTP INIT, as the port a filter most often
// lets through, and for UDP 33434, the port IANA registers for tracing
// routes, which is almost never in use, so a host answers it with a report
// that nothing listens there.
func DefaultProbePort(kind ProbeKind) int {
	if kind == ProbeUDP {
		return udpProbePort
	}
	return tcpProbePort
}

// The default ports of the methods that take ports.
const (
	tcpProbePort = 80
	udpProbePort = 33434
)

// option is the command-line spelling of the method.
func (k ProbeKind) option() string {
	return [...]string{"-PA", "-PU", "-PY", "-PE", "-PP", "-PM"}[k]
}

// title names the method for a message.
func (k ProbeKind) title() string {
	return [...]string{"host discovery by ACK", "host discovery by UDP", "host discovery by SCTP INIT",
		"host discovery by echo request", "host discovery by timestamp request", "host discovery by address mask request"}[k]
}

// said is what the method sends, for a message about what a host gave no
// answer to: "an ACK to port(s) 80".
func (p Probe) said() string {
	ports := ""
	if p.Kind.hasPorts() {
		ports = " to port(s) " + joinPorts(p.ports())
	}
	return [...]string{"an ACK", "a UDP datagram", "an SCTP INIT", "an echo request", "a timestamp request", "an address mask request"}[p.Kind] + ports
}

// found names the method for the report (output.Host.FoundBy).
func (k ProbeKind) found() string {
	return [...]string{output.FoundACK, output.FoundUDP, output.FoundSCTP, output.FoundEcho, output.FoundTimestamp, output.FoundMask}[k]
}

// reason is the answer an ICMP method draws, in the words of the report
// (output.Host.FoundReason); empty for a method that sends to ports.
func (k ProbeKind) reason() string {
	switch k {
	case ProbeEcho:
		return output.ReasonEchoReply
	case ProbeTimestamp:
		return output.ReasonTimestampReply
	case ProbeMask:
		return output.ReasonMaskReply
	}
	return ""
}

// hasPorts reports whether the method sends to ports.
func (k ProbeKind) hasPorts() bool {
	return k == ProbeACK || k == ProbeUDP || k == ProbeSCTP
}

// query is the ICMP request of an ICMP method, for the family of dst; false
// when the method sends none there. Timestamp and address mask requests
// exist in IPv4 alone (RFC 4443 defines neither).
func (k ProbeKind) query(dst netip.Addr) (uint8, bool) {
	v4 := dst.Unmap().Is4()
	switch {
	case k == ProbeEcho && v4:
		return packet.ICMPv4Echo, true
	case k == ProbeEcho:
		return packet.ICMPv6Echo, true
	case k == ProbeTimestamp && v4:
		return packet.ICMPv4Timestamp, true
	case k == ProbeMask && v4:
		return packet.ICMPv4MaskRequest, true
	}
	return 0, false
}

// Probe is one method of host discovery by packet and the ports it is sent
// to.
type Probe struct {
	// Kind is the method.
	Kind ProbeKind
	// Ports are the ports, for a method that takes them; nil means
	// DefaultProbePort.
	Ports []int
}

// validate checks the method and its ports.
func (p Probe) validate() error {
	if p.Kind < ProbeACK || p.Kind > ProbeMask {
		return fmt.Errorf("host discovery method %d is not one RaadMap has", p.Kind)
	}
	if !p.Kind.hasPorts() && len(p.Ports) > 0 {
		return fmt.Errorf("%s takes no ports", p.Kind.option())
	}
	for _, port := range p.Ports {
		if port < minTCPPort || port > maxTCPPort {
			return fmt.Errorf("%s port %d is outside %d-%d", p.Kind.option(), port, minTCPPort, maxTCPPort)
		}
	}
	return nil
}

// ports returns the ports the method is sent to: those named, or its
// default; one empty entry for a method that takes none.
func (p Probe) ports() []int {
	switch {
	case !p.Kind.hasPorts():
		return []int{0}
	case len(p.Ports) == 0:
		return []int{DefaultProbePort(p.Kind)}
	}
	return p.Ports
}

// probeJobs yields one attempt for each method, port and host, the hosts
// in the inner loop so consecutive probes go to different hosts. A host
// local network discovery already sends an echo request to is sent none
// here, and a method with no request in a host's address family sends it
// nothing.
func (r *run) probeJobs(group []*hostState) iter.Seq[job] {
	return func(yield func(job) bool) {
		for i := range r.s.cfg.Probes {
			p := &r.s.cfg.Probes[i]
			for _, port := range p.ports() {
				for _, h := range group {
					if !r.probes(p, h) {
						continue
					}
					if !yield(job{target: h.target, port: port, host: h, index: notListed, discovery: true, probe: p}) {
						return
					}
				}
			}
		}
	}
}

// probes reports whether a method is sent to a host.
func (r *run) probes(p *Probe, h *hostState) bool {
	addr := h.target.Addr
	if _, ok := p.Kind.query(addr); !ok && !p.Kind.hasPorts() {
		return false
	}
	local := r.s.cfg.Local
	return !(p.Kind == ProbeEcho && local.on() && local.Echo && local.Finder.Attached(addr))
}

// attemptProbe sends one probe of host discovery by packet and, when the
// host answers it, marks the host up.
func (r *run) attemptProbe(j job) {
	e := r.s.pacer.begin()
	wait := r.s.waitFor(j)
	latency, answered, how, reason, err := r.s.sendProbe(r.ctx, j, wait)
	switch {
	case err != nil:
		r.s.pacer.end(e, signalAnswered)
		r.s.logf(LogDebug, "%s: %s could not be sent: %v", j.host.ip, j.probe.Kind.option(), err)
		return
	case answered:
		r.s.pacer.end(e, signalAnswered)
	case latency >= r.s.cfg.ConnectTimeout:
		r.s.pacer.end(e, signalDropped)
	default:
		r.s.pacer.end(e, signalNeutral)
	}
	if !answered {
		return
	}
	j.host.noteFound(j.probe.Kind.found(), reason, j.port)
	if j.host.answered(latency, false) {
		r.s.logf(LogInfo, "Host %s is up: %s", j.host.ip, how)
		if r.s.cfg.Reverse == ReverseUp {
			r.reverse.request(j.host)
		}
	}
}

// sendProbe sends one probe and waits for the host's answer. how words the
// answer for a message.
func (s *Scanner) sendProbe(ctx context.Context, j job, wait time.Duration) (latency time.Duration, answered bool, how, reason string, err error) {
	addr, port := j.target.Addr, uint16(j.port)
	switch j.probe.Kind {
	case ProbeUDP:
		answer := s.askUDP(ctx, addr, j.port, probe.DatagramsFor(j.port)[0], wait)
		if answer.local || answer.unsent {
			return answer.latency, false, "", "", errUnsent
		}
		return answer.latency, answer.fromHost(), fmt.Sprintf("port %d/udp %s", j.port, answerWord(answer.reason)), answer.reason, nil
	case ProbeACK:
		if s.raw == nil {
			return 0, false, "", "", errNoTransport
		}
		answer, err := s.raw.probe(ctx, TechniqueACK, addr, port, wait)
		answered := err == nil && answer.answered && answer.reply.Kind == packet.KindTCP
		return answer.latency, answered, fmt.Sprintf("port %d/tcp answered an ACK with a reset", j.port), output.ReasonReset, err
	case ProbeSCTP:
		answer, err := s.sctpProbe(ctx, addr, port, wait)
		answered := err == nil && answer.answered && answer.reply.Kind == packet.KindSCTP
		reason = output.ReasonAbort
		if answered && answer.reply.SCTP.Chunk == packet.SCTPChunkInitAck {
			reason = output.ReasonInitAck
		}
		return answer.latency, answered, fmt.Sprintf("port %d/sctp answered an INIT", j.port), reason, err
	}
	kind, _ := j.probe.Kind.query(addr)
	answer, err := s.queryICMP(ctx, addr, kind, wait)
	answered = err == nil && answer.answered && answer.reply.Kind == packet.KindICMPReply
	return answer.latency, answered, "it answered " + aOrAn(packet.QueryWord(kind)), j.probe.Kind.reason(), err
}

// aOrAn puts the right article before a noun phrase.
func aOrAn(phrase string) string {
	if strings.ContainsRune("aeiou", rune(phrase[0])) {
		return "an " + phrase
	}
	return "a " + phrase
}

// queryICMP sends one ICMP query of the given type to dst and waits for its
// reply, or an ICMP error about it, for at most wait. The query carries the
// run's local port as its identifier and its type as its sequence number,
// so the reply is told from another's.
func (s *Scanner) queryICMP(ctx context.Context, dst netip.Addr, kind uint8, wait time.Duration) (synAnswer, error) {
	if s.raw == nil {
		return synAnswer{}, errNoTransport
	}
	h := s.raw
	local, err := h.transport.Local(dst)
	if err != nil {
		return synAnswer{}, err
	}
	proto, id, seq := uint8(packet.ProtoICMP), local.Port(), uint16(kind)
	q := packet.NewICMPQuery(kind, id, seq, time.Now())
	message := q.Marshal()
	if !dst.Unmap().Is4() {
		proto, message = packet.ProtoICMPv6, q.MarshalV6(local.Addr(), dst)
	}
	answer, done := h.exchange.Expect(packet.NewFlow(proto, dst, 0, id), func(r packet.Reply) bool { return r.ICMPSeq == seq })
	defer done()
	return h.sendAndWait(ctx, answer, local.Addr(), dst, proto, message, wait,
		fmt.Sprintf("%s %s > %s %s id=%d seq=%d", packet.ProtoName(proto), local.Addr(), dst, packet.QueryWord(kind), id, seq))
}

// errUnsent is returned for a UDP probe this machine could not send.
var errUnsent = fmt.Errorf("this machine could not send the datagram")

// errNoTransport is returned by a probe that needs the packet transport in
// a scanner that has none: a configuration that asks for the probe opens
// it (Config.PacketNeeds), so this is a fault of the caller.
var errNoTransport = fmt.Errorf("the packet transport is not open: the configuration did not ask for anything that needs it")

// sendAndWait sends one packet that the caller already waits on and returns
// the first answer, or the whole wait. said words the packet for the trace.
func (h *prober) sendAndWait(ctx context.Context, answer <-chan packet.Reply, local, dst netip.Addr, proto uint8, payload []byte, wait time.Duration, said string) (synAnswer, error) {
	begun := time.Now()
	if err := h.transport.SendIP(dst, proto, 0, payload); err != nil {
		h.tracef("%s %s: not sent: %v", traceSent, said, err)
		return synAnswer{}, err
	}
	h.tracef("%s %s", traceSent, said)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case reply := <-answer:
		h.tracef("%s %s", traceReceived, reply.Describe(local))
		return synAnswer{reply: reply, answered: true, latency: reply.At.Sub(begun)}, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	return synAnswer{latency: time.Since(begun)}, nil
}
