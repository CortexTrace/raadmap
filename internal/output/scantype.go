package output

// Scan types, for Report.Scan: how the scan learnt the state of each port.
const (
	// ScanConnect is a scan by ordinary TCP connection. It is what an empty
	// Report.Scan means.
	ScanConnect = "connect"
	// ScanSYN is a half-open scan: a SYN to each port, and no connection.
	ScanSYN = "syn"
	// ScanACK is an ACK scan (-sA): an ACK to each port, which tells
	// whether a filter lets it through and not whether the port is open.
	ScanACK = "ack"
	// ScanWindow is a window scan (-sW): the ACK of ScanACK, read for the
	// window of the reset that answers it.
	ScanWindow = "window"
	// ScanMaimon is a FIN-ACK scan (-sM): a segment with FIN and ACK set to
	// each port.
	ScanMaimon = "maimon"
	// ScanSCTPInit names the SCTP INIT scan (-sY) in the XML report.
	ScanSCTPInit = "sctpinit"
	// ScanIPProto names the IP protocol scan (-sO) in the XML report.
	ScanIPProto = "ipproto"
)

// scanWords are the words that depend on how the ports were scanned. A
// record carries the reason the scanner gave it; these serve where a format
// speaks of ports that have no record of their own, or of the host as a
// whole. This is the one place they are chosen, so every format says the
// same of the same scan.
type scanWords struct {
	// open and closed are the reasons those states imply.
	open, closed string
	// upByOpen and upByClosed say what shows a host to be up.
	upByOpen, upByClosed string
	// silent completes "none of the N ports tried ...", for a host that
	// did not answer.
	silent string
}

// The words of each scan type.
var (
	connectWords = scanWords{
		open: ReasonConnected, closed: ReasonRefused,
		upByOpen: "a port accepted a connection", upByClosed: "a port refused a connection",
		silent: "accepted or refused a connection",
	}
	synWords = scanWords{
		open: ReasonSynAck, closed: ReasonReset,
		upByOpen: "a port answered a SYN with a SYN-ACK", upByClosed: "a port answered a SYN with a reset",
		silent: "answered a SYN",
	}
	ackWords = scanWords{
		closed:     ReasonReset,
		upByClosed: "a port answered an ACK with a reset",
		silent:     "answered an ACK",
	}
	windowWords = scanWords{
		open: ReasonResetWindow, closed: ReasonReset,
		upByOpen: "a port answered an ACK with a reset that offered a window", upByClosed: "a port answered an ACK with a reset",
		silent: "answered an ACK",
	}
	maimonWords = scanWords{
		closed:     ReasonReset,
		upByClosed: "a port answered a FIN-ACK with a reset",
		silent:     "answered a FIN-ACK",
	}
)

// wordsOf returns the words of a scan type; an empty or unknown type is a
// scan by connection.
func wordsOf(scan string) scanWords {
	switch scan {
	case ScanSYN:
		return synWords
	case ScanACK:
		return ackWords
	case ScanWindow:
		return windowWords
	case ScanMaimon:
		return maimonWords
	}
	return connectWords
}

// scanTypeOf returns a report's scan type, with the default written out.
func scanTypeOf(r Report) string {
	switch r.Scan {
	case ScanSYN, ScanACK, ScanWindow, ScanMaimon:
		return r.Scan
	}
	return ScanConnect
}
