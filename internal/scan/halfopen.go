package scan

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/ports"
)

// Technique is the way a scan learns the state of a TCP port.
type Technique int

// The techniques.
const (
	// TechniqueConnect opens an ordinary TCP connection to each port. It is
	// the default and needs no privileges.
	TechniqueConnect Technique = iota
	// TechniqueSYN sends the first segment of a connection (a SYN) and
	// reads what the port answers, without ever completing the connection:
	// the half-open scan. It needs the right to open raw sockets.
	TechniqueSYN
	// TechniqueACK sends a segment that acknowledges data no connection
	// ever sent (an ACK). Every TCP port, open or closed, answers it with
	// a reset (RFC 9293 section 3.10.7), so the scan learns nothing of
	// whether a port is open: it learns whether a filter lets the segment
	// through. A reset makes the port unfiltered; silence or an ICMP
	// unreachable report makes it filtered.
	TechniqueACK
	// TechniqueWindow sends the same ACK and reads the receive window of
	// the reset that answers it: some systems offer a window in the reset
	// of a listening port and none in that of a closed one. Most systems
	// offer none in either, and then every port it reaches reads closed.
	TechniqueWindow
	// TechniqueMaimon sends a segment with FIN and ACK set. RFC 9293 has
	// every port answer it with a reset; some systems derived from BSD
	// drop it at a listening port instead. A reset makes the port closed,
	// silence leaves it between open and filtered.
	TechniqueMaimon
)

// Packet reports whether the technique builds its own segments, which
// needs the right to open raw sockets.
func (t Technique) Packet() bool {
	return t != TechniqueConnect
}

// option is the command-line spelling of the technique, for a message.
func (t Technique) option() string {
	return [...]string{"-sT", "-sS", "-sA", "-sW", "-sM"}[t]
}

// title names the technique's scan for a message: "a half-open scan".
func (t Technique) title() string {
	return [...]string{"a scan by connection", "a half-open scan", "an ACK scan", "a window scan", "a FIN-ACK scan"}[t]
}

// segment are the control bits of the segment whose answer settles a
// port under the technique: those of its probe, and a SYN for a scan by
// connection, which opens with one.
func (t Technique) segment() packet.TCPFlags {
	if t == TechniqueConnect {
		return packet.FlagSYN
	}
	return t.flags()
}

// flags are the control bits of the technique's probe.
func (t Technique) flags() packet.TCPFlags {
	switch t {
	case TechniqueSYN:
		return packet.FlagSYN
	case TechniqueMaimon:
		return packet.FlagFIN | packet.FlagACK
	default:
		return packet.FlagACK
	}
}

// What a SYN of the half-open scan carries, beside its addresses and
// sequence number. They are the values of an ordinary client that opens a
// connection: a full receive window and the largest segment an Ethernet
// path carries (1,500 bytes less the fixed IP and TCP headers, RFC 9293
// section 3.7.1).
const (
	synWindow  = 65535
	synMSSIPv4 = 1460
	synMSSIPv6 = 1440
)

// ackWindow is the receive window an ACK, or a FIN with ACK, offers: what
// an ordinary connection in progress might.
const ackWindow = 1024

// The words that open a line of the packet trace.
const (
	traceSent     = "SENT"
	traceReceived = "RCVD"
	traceConnect  = "CONN"
	traceDatagram = "DGRM"
)

// PrivilegeError is returned by New when a scan was asked for that this
// program has not the right to make. The scan does not go on in another
// way: the operator asked for one kind of scan and is told why it cannot
// be made.
type PrivilegeError struct {
	// What names what was asked that needs the right, with its option:
	// "a half-open scan (-sS)".
	What string
	// Help says what the system asks for.
	Help string
	// Instead names a scan that needs no special privileges and answers
	// the same question, when there is one: the scan by connection for a
	// half-open scan asked for alone. It is empty for everything else,
	// which nothing unprivileged can stand in for.
	Instead string
	// Cause is what the system answered.
	Cause error
}

// Error says what was asked, why it cannot be done, what would allow it,
// that nothing was sent and, when there is one, what may be asked for
// instead.
func (e *PrivilegeError) Error() string {
	verb := "sends"
	if strings.Contains(e.What, " and ") {
		verb = "send"
	}
	text := e.What + " " + verb + " packets RaadMap builds itself, which needs sockets this program may not open. " +
		"To allow it, " + e.Help + ". Nothing was sent."
	if e.Instead != "" {
		text += " " + e.Instead
	}
	return text
}

// Unwrap returns what the system answered.
func (e *PrivilegeError) Unwrap() error { return e.Cause }

// UnsupportedError is returned by New on a system with no packet
// transport, when something that needs one was asked for.
type UnsupportedError struct {
	// What names what was asked, with its option.
	What string
	// Instead names a scan this system offers that answers the same
	// question, as for PrivilegeError; empty when there is none.
	Instead string
}

// Error says what cannot be done here, that nothing was sent and, when
// there is one, what may be asked for instead.
func (e *UnsupportedError) Error() string {
	verb := "is"
	if strings.Contains(e.What, " and ") {
		verb = "are"
	}
	text := e.What + " " + verb + " not offered on this system: RaadMap has no way to send and read packets of its own here. " +
		"Nothing was sent."
	if e.Instead != "" {
		text += " " + e.Instead
	}
	return text
}

// connectionInstead is what a refused half-open scan may be replaced by:
// the scan by connection answers the same question of every port without
// special privileges. Nothing stands in for the other things that build
// packets, which ask what a connection cannot.
const connectionInstead = "A scan by ordinary connection (-sT) needs no special privileges and finds the same open and closed ports."

// insteadOf is what may be asked for in place of the things that need the
// packet transport under cfg: connectionInstead when the half-open scan is
// all of them, nothing otherwise.
func insteadOf(cfg Config) string {
	if needs := cfg.PacketNeeds(); len(needs) == 1 && cfg.Technique == TechniqueSYN {
		return connectionInstead
	}
	return ""
}

// prober makes the probes of every scan that builds its own packets: the
// TCP techniques other than connection, the SCTP and IP protocol scans,
// host discovery by packet and the tracing of routes.
//
// No probe's identifying number is drawn afresh: a TCP sequence or
// acknowledgement number, an SCTP initiate tag, is computed from the
// address and port probed and a secret of this run (keyed), so a reply can
// be checked against the probe it claims to answer without a table of what
// was sent, and a late answer to a first attempt still fits the retry of
// the same port.
type prober struct {
	// transport sends the packets; it refuses one to a port the run
	// excludes (guardedTransport).
	transport packet.Transport
	// excluded are the ports the run excludes, from which a probe that
	// chooses its own port picks another (freePort).
	excluded ports.Excluded
	exchange *packet.Exchange
	secret   maphash.Seed
	// trace receives one line for each packet sent and received, or is nil.
	trace func(line string)
}

// newProber opens the packet transport: the one the configuration carries,
// or the system's, which is where a missing privilege is found, before
// anything is sent. what names what was asked that needs it, for the
// message that refuses it.
func newProber(cfg Config, what string) (*prober, error) {
	h := &prober{exchange: packet.NewExchange(), secret: maphash.MakeSeed(), trace: cfg.PacketTrace}
	if cfg.OpenTransport == nil {
		cfg.OpenTransport = packet.Open
	}
	transport, err := cfg.OpenTransport(func(reply packet.Reply) { h.exchange.Deliver(reply) })
	switch {
	case errors.Is(err, packet.ErrPermission):
		return nil, &PrivilegeError{What: what, Help: packet.PermissionHelp(), Instead: insteadOf(cfg), Cause: err}
	case errors.Is(err, packet.ErrUnsupported):
		return nil, &UnsupportedError{What: what, Instead: insteadOf(cfg)}
	case err != nil:
		return nil, fmt.Errorf("%s could not open its sockets: %w. Nothing was sent", what, err)
	}
	h.transport, h.excluded = guardedTransport{Transport: transport, excluded: cfg.Excluded}, cfg.Excluded
	return h, nil
}

// The uses of a keyed number, each its own so that two probes of one port
// never share one.
const (
	keySYN uint8 = iota
	keyACK
	keySCTP
	keyProtocol
	keyRoute
)

// keyed is a number for one use, address and port, from the run's secret.
func (h *prober) keyed(use uint8, dst netip.Addr, port uint16) uint32 {
	var hash maphash.Hash
	hash.SetSeed(h.secret)
	addr := dst.Unmap().As16()
	_, _ = hash.Write(addr[:])
	_, _ = hash.Write([]byte{byte(port >> 8), byte(port), use})
	return uint32(hash.Sum64())
}

// sequence is the sequence number of the SYN for one address and port.
func (h *prober) sequence(dst netip.Addr, port uint16) uint32 {
	return h.keyed(keySYN, dst, port)
}

// answersACK returns the rule that tells a true answer to an ACK, or a FIN
// with ACK, that acknowledged ack, from a stray packet of the same flow.
//
// A port that answers a segment carrying ACK with a reset gives the reset
// the sequence number the segment acknowledged, and sets no ACK of its
// own (RFC 9293 section 3.10.7.1 for a closed port, 3.10.7.2 for a
// listening one). An ICMP error quotes the probe's own sequence number,
// seq.
func answersACK(seq, ack uint32) func(packet.Reply) bool {
	return func(r packet.Reply) bool {
		if r.Kind == packet.KindUnreachable {
			return r.TCP.Seq == seq
		}
		return r.Kind == packet.KindTCP && r.TCP.Flags.Has(packet.FlagRST) && r.TCP.Seq == ack
	}
}

// answers returns the rule that tells a true answer to the SYN numbered seq
// from a stray packet of the same flow.
//
// A port that answers a SYN acknowledges the sequence number after it,
// whether it accepts (SYN and ACK) or refuses (RST and ACK): RFC 9293
// sections 3.5 and 3.10.7.1. An ICMP error quotes the SYN itself, sequence
// number included (RFC 792). Anything else on the flow is not ours.
func answers(seq uint32) func(packet.Reply) bool {
	return func(r packet.Reply) bool {
		if r.Kind == packet.KindUnreachable {
			return r.TCP.Seq == seq
		}
		if r.Kind != packet.KindTCP {
			return false
		}
		flags := r.TCP.Flags
		if !flags.Has(packet.FlagACK) || r.TCP.Ack != seq+1 {
			return false
		}
		return flags.Has(packet.FlagRST) || flags.Has(packet.FlagSYN)
	}
}

// synAnswer is what one SYN drew.
type synAnswer struct {
	// reply is the answer, meaningful when answered is set.
	reply    packet.Reply
	answered bool
	// latency is the time from the SYN to its answer, or the whole wait.
	latency time.Duration
}

// probe sends one probe of a technique to a port and waits for its
// answer, for at most wait. An error means the probe could not be sent.
//
// A port that answers SYN-ACK has set a connection half up and will keep
// it, sending its SYN-ACK again, until it is told otherwise or gives up.
// RaadMap tells it at once, with a reset of its own. This machine's kernel
// usually sends one too, because the SYN-ACK belongs to no connection it
// knows (RFC 9293 section 3.10.7.1), but RaadMap does not count on that: a
// kernel set to stay silent towards unexpected segments, or a local packet
// filter that drops the kernel's reset, would leave the half-open
// connection for the target to time out. A second reset does no harm: it
// arrives for a connection that is already gone and is discarded.
//
// An ACK, or a FIN with ACK, carries a keyed acknowledgement number, which
// the reset that answers it returns as its sequence number.
func (h *prober) probe(ctx context.Context, technique Technique, dst netip.Addr, port uint16, wait time.Duration) (synAnswer, error) {
	local, err := h.transport.Local(dst)
	if err != nil {
		return synAnswer{}, err
	}
	seq := h.sequence(dst, port)
	segment := packet.TCPHeader{SrcPort: local.Port(), DstPort: port, Seq: seq, Flags: technique.flags(), Window: synWindow, MSS: synMSS(dst)}
	accept := answers(seq)
	if technique != TechniqueSYN {
		segment.Ack, segment.Window, segment.MSS = h.keyed(keyACK, dst, port), ackWindow, 0
		accept = answersACK(seq, segment.Ack)
	}
	answer, done := h.exchange.Expect(packet.NewFlow(packet.ProtoTCP, dst, port, local.Port()), accept)
	defer done()
	begun := time.Now()
	if err := h.send(local, dst, segment); err != nil {
		return synAnswer{}, err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case reply := <-answer:
		h.tracef("%s %s", traceReceived, reply.Describe(local.Addr()))
		if technique == TechniqueSYN && reply.Kind == packet.KindTCP && !reply.TCP.Flags.Has(packet.FlagRST) {
			// The port is open. Its state is settled whether or not the
			// reset can be sent, so a failure to send it changes nothing.
			_ = h.send(local, dst, packet.TCPHeader{SrcPort: local.Port(), DstPort: port, Seq: seq + 1, Flags: packet.FlagRST})
		}
		return synAnswer{reply: reply, answered: true, latency: reply.At.Sub(begun)}, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	return synAnswer{latency: time.Since(begun)}, nil
}

// synMSS is the largest segment a SYN to dst offers to receive.
func synMSS(dst netip.Addr) uint16 {
	if dst.Unmap().Is4() {
		return synMSSIPv4
	}
	return synMSSIPv6
}

// send writes one segment from local to a port of dst and traces it.
func (h *prober) send(local netip.AddrPort, dst netip.Addr, header packet.TCPHeader) error {
	err := h.transport.SendTCP(dst, header.Marshal(local.Addr(), dst))
	if err != nil {
		h.tracef("%s TCP %s > %s %s: not sent: %v", traceSent, local, netip.AddrPortFrom(dst, header.DstPort), header, err)
		return err
	}
	h.tracef("%s TCP %s > %s %s", traceSent, local, netip.AddrPortFrom(dst, header.DstPort), header)
	return nil
}

// tracef writes one line of the packet trace, when one was asked for.
func (h *prober) tracef(format string, args ...any) {
	if h.trace != nil {
		h.trace(fmt.Sprintf(format, args...))
	}
}

// close releases the transport.
func (h *prober) close() {
	_ = h.transport.Close()
}

// halfOpenAttempt makes one attempt of a packet technique for a TCP port
// and classifies how it ended. The caller has already taken a slot from the
// limiter. The reason of the outcome names the reply that decided the
// state. An attempt of host discovery is always a SYN, whatever technique
// the ports are scanned by: a host is up when any port answers it.
func (s *Scanner) halfOpenAttempt(ctx context.Context, j job) outcome {
	technique := s.cfg.Technique
	if j.discovery || technique == TechniqueConnect {
		technique = TechniqueSYN
	}
	e := s.pacer.begin()
	wait := s.waitFor(j)
	answer, err := s.raw.probe(ctx, technique, j.target.Addr, uint16(j.port), wait)
	out := classifyTechnique(technique, answer, err, ctx.Err() != nil)
	out.latency, out.wait = answer.latency, wait
	if out.local {
		s.pacer.localFailure(e)
	}
	s.pacer.end(e, out.signal(s.cfg.ConnectTimeout))
	return out
}

// classifyTechnique turns what a probe of a technique drew into an
// outcome. A SYN is read by classifyAnswer. The others:
//
//   - an ACK (-sA): a reset makes the port unfiltered, for a filter let the
//     segment through and the host answered it; an unreachable report or
//     silence makes it filtered.
//   - the same ACK read for its window (-sW): a reset that offers a window
//     makes the port open, one that offers none closed.
//   - a FIN with ACK (-sM): a reset makes the port closed; silence leaves
//     it open|filtered, for an open port of a system that drops the
//     segment and a filter that drops it look the same.
func classifyTechnique(technique Technique, answer synAnswer, err error, stopped bool) outcome {
	if technique == TechniqueSYN || err != nil || !answer.answered {
		out := classifyAnswer(answer, err, stopped)
		if technique == TechniqueMaimon && out.reason == output.ReasonNoAnswer {
			out.state = stateOpenFiltered
		}
		return out
	}
	if answer.reply.Kind == packet.KindUnreachable {
		return outcome{state: stateFiltered, reason: rejectReason(answer.reply)}
	}
	switch technique {
	case TechniqueACK:
		return outcome{state: stateUnfiltered, reason: output.ReasonReset}
	case TechniqueWindow:
		if answer.reply.TCP.Window > 0 {
			return outcome{state: stateOpen, reason: output.ReasonResetWindow}
		}
	}
	return outcome{state: stateClosed, reason: output.ReasonReset}
}

// rejectReason names the reason of a port filtered by an ICMP error from
// its code: a "destination unreachable" report of IPv4 (RFC 792, RFC 1122,
// RFC 1812) or of IPv6 (RFC 4443), each code its own reason
// (output.UnreachableReason). Any other error is ReasonUnreachable.
func rejectReason(r packet.Reply) string {
	switch {
	case r.ICMPType == packet.ICMPv4Unreachable && r.Flow.Remote.Addr().Unmap().Is4():
		return output.UnreachableReason(false, r.ICMPCode)
	case r.ICMPType == packet.ICMPv6Unreachable && !r.Flow.Remote.Addr().Unmap().Is4():
		return output.UnreachableReason(true, r.ICMPCode)
	}
	return output.ReasonUnreachable
}

// classifyAnswer turns what a SYN drew into an outcome. stopped says the
// scan's context had ended when the probe returned.
func classifyAnswer(answer synAnswer, err error, stopped bool) outcome {
	switch {
	case err != nil:
		// The SYN was never sent. The system's reason is sorted as it is
		// for a connection: this machine's shortage, or its own routing
		// or packet filter reporting the address out of reach.
		return classify(err, stopped)
	case !answer.answered && stopped:
		return outcome{aborted: true}
	case !answer.answered:
		return outcome{state: stateFiltered, reason: output.ReasonNoAnswer}
	case answer.reply.Kind == packet.KindUnreachable:
		return outcome{state: stateFiltered, reason: rejectReason(answer.reply)}
	case answer.reply.TCP.Flags.Has(packet.FlagRST):
		return outcome{state: stateClosed, reason: output.ReasonReset}
	default:
		return outcome{state: stateOpen, reason: output.ReasonSynAck}
	}
}
