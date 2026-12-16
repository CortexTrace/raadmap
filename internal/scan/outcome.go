package scan

import (
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// outcome is how one connection attempt ended.
type outcome struct {
	// state and reason are what the port is reported as; they are
	// meaningful only when neither local nor aborted is set.
	state  portState
	reason string
	// latency is the time the attempt took.
	latency time.Duration
	// conn is the open connection of an open port; it belongs to the caller.
	conn net.Conn
	// local means this machine could not make the attempt (it ran out of
	// sockets or ports), so the outcome says nothing about the target.
	local bool
	// aborted means the scan was stopped while the attempt was under way.
	aborted bool
}

// answered reports whether the attempt drew a reply, from the host or from
// the network, for the pacer. An attempt that was never really made counts
// as answered, because it is no sign of a network that cannot keep up.
func (o outcome) answered() bool {
	return o.local || o.aborted || o.reason != output.ReasonNoAnswer
}

// fromHost reports whether the host itself replied, which is what makes it
// up: it accepted the connection or refused it.
func (o outcome) fromHost() bool {
	return !o.local && !o.aborted && (o.state == stateOpen || o.state == stateClosed)
}

// classify turns the result of a connection attempt into an outcome.
// stopped says the scan's context had ended when the attempt returned.
func classify(err error, stopped bool) outcome {
	switch {
	case err == nil:
		return outcome{state: stateOpen, reason: output.ReasonConnected}
	case stopped:
		return outcome{aborted: true}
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

// isLocalFailure reports whether err means this machine could not make the
// connection, whatever the target would have said.
func isLocalFailure(err error) bool {
	return isAny(err, localErrnos)
}

// isAny reports whether err wraps one of the given error numbers.
func isAny(err error, numbers []syscall.Errno) bool {
	for _, n := range numbers {
		if errors.Is(err, n) {
			return true
		}
	}
	return false
}
