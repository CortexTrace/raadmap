package scan

import (
	"errors"
	"net"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// outcome is how one connection attempt ended.
type outcome struct {
	// state and reason are what the port is reported as; they are
	// meaningful only when neither local nor aborted is set.
	state  portState
	reason string
	// latency is the time the attempt took, and wait the longest it was
	// allowed to take.
	latency, wait time.Duration
	// conn is the open connection of an open port; it belongs to the caller.
	conn net.Conn
	// local means this machine could not make the attempt (it ran out of
	// sockets or ports), so the outcome says nothing about the target.
	local bool
	// aborted means the scan was stopped while the attempt was under way.
	aborted bool
	// unsent means this machine could not send the probe for a reason a
	// wait would not cure (a system that refuses a raw socket of an IP
	// protocol, say): the port is left untested at once.
	unsent bool
	// icmpReport means the answer was an ICMP error, which a host limits
	// how often it sends (udp_pace.go).
	icmpReport bool
}

// waitedFull reports whether the attempt was allowed the whole timeout,
// ceiling, rather than a wait the adaptive timer shortened.
func (o outcome) waitedFull(ceiling time.Duration) bool {
	return o.wait >= ceiling
}

// signal says what the attempt tells the pacer. A reply, from the host or
// from the network, is an answer, and so is an attempt that was never
// really made, because it is no sign of a network that cannot keep up.
// Silence is a drop only when the attempt waited the whole timeout,
// ceiling: an attempt given up sooner may only have stopped listening
// before a slow answer came, so it is neutral.
func (o outcome) signal(ceiling time.Duration) signal {
	switch {
	case o.local || o.aborted || o.unsent || o.reason != output.ReasonNoAnswer:
		return signalAnswered
	case o.waitedFull(ceiling):
		return signalDropped
	}
	return signalNeutral
}

// fromHost reports whether the host itself replied, which is what makes it
// up: it accepted the connection or refused it, or answered a probe of its
// own making in any way but an unreachable report.
func (o outcome) fromHost() bool {
	return !o.local && !o.aborted && !o.unsent && (o.state == stateOpen || o.state == stateClosed || o.state == stateUnfiltered)
}

// classify turns the result of a connection attempt into an outcome.
// stopped says the scan's context had ended when the attempt returned.
func classify(err error, stopped bool) outcome {
	switch {
	case err == nil:
		return outcome{state: stateOpen, reason: output.ReasonConnected}
	case stopped:
		return outcome{aborted: true}
	case errors.Is(err, errExcludedPort):
		return outcome{unsent: true}
	case isAny(err, refusedErrnos):
		return outcome{state: stateClosed, reason: output.ReasonRefused}
	case isAny(err, unreachableErrnos):
		return outcome{state: stateFiltered, reason: output.ReasonUnreachable}
	case isLocalFailure(err):
		return outcome{local: true}
	default:
		// A timeout, ours or the kernel's, and anything unrecognised: the
		// port gave no answer we could read.
		return outcome{state: stateFiltered, reason: output.ReasonNoAnswer}
	}
}

// classifyUDP turns the result of one datagram exchange into an outcome.
// stopped says the scan's context had ended when the exchange returned.
//
// An answer makes the port open. The error "connection refused" is how the
// operating system passes on the host's ICMP "port unreachable" message:
// the port is closed. Any other report that the port cannot be reached
// makes it filtered. Silence settles nothing: the port is open or a filter
// dropped the datagram, and the scan cannot tell which.
func classifyUDP(err error, stopped bool) outcome {
	switch {
	case err == nil:
		return outcome{state: stateOpen, reason: output.ReasonUDPResponse}
	case stopped:
		return outcome{aborted: true}
	case errors.Is(err, errExcludedPort):
		return outcome{unsent: true}
	case isTimeout(err):
		return outcome{state: stateOpenFiltered, reason: output.ReasonNoAnswer}
	case isAny(err, refusedErrnos):
		return outcome{state: stateClosed, reason: output.ReasonPortUnreachable}
	case isAny(err, unreachableErrnos), isAny(err, udpUnreachableErrnos):
		return outcome{state: stateFiltered, reason: output.ReasonUnreachable}
	case isLocalFailure(err):
		return outcome{local: true}
	default:
		return outcome{state: stateOpenFiltered, reason: output.ReasonNoAnswer}
	}
}

// isLocalFailure reports whether err means this machine could not make the
// connection, whatever the target would have said.
func isLocalFailure(err error) bool {
	return isAny(err, localErrnos)
}

// isAny reports whether err wraps one of the given error numbers.
func isAny(err error, numbers []errno) bool {
	for _, n := range numbers {
		if errors.Is(err, n) {
			return true
		}
	}
	return false
}
