package ports

import (
	"errors"
	"strings"
)

// Transport is a transport protocol whose ports RaadMap scans.
type Transport int

// The transports.
const (
	// TCP is the Transmission Control Protocol (RFC 9293).
	TCP Transport = iota
	// UDP is the User Datagram Protocol (RFC 768).
	UDP
	// SCTP is the Stream Control Transmission Protocol (RFC 9260).
	SCTP
	// transports is how many there are.
	transports
)

// scope says which transports an item of a port expression is for.
type scope int

const (
	// scopeAny is an item before any prefix: for every transport scanned.
	scopeAny scope = iota
	// scopeTCP is an item under "T:".
	scopeTCP
	// scopeUDP is an item under "U:".
	scopeUDP
	// scopeSCTP is an item under "S:".
	scopeSCTP
)

// scopeOf is the scope of the prefix of a transport.
var scopeOf = [transports]scope{TCP: scopeTCP, UDP: scopeUDP, SCTP: scopeSCTP}

// Selection is a port expression sorted by the transport each item is for.
type Selection struct {
	// any holds, for each transport, the ports of the items that carry no
	// prefix. A named set such as top100 differs between transports, which
	// is why the two are kept apart.
	any [transports][]int
	// named holds, for each transport, the ports of the items under that
	// transport's prefix.
	named [transports][]int
	// firstItem is, for each transport, the first item typed under its
	// prefix ("T:", "U:", "S:"), as typed, for a message; empty when there
	// is none.
	firstItem [transports]string
}

// For returns the ports the expression selects for one transport, in
// ascending order: the items under that transport's prefix and the items
// under no prefix.
func (s Selection) For(t Transport) []int {
	return sortedUnique(append(append([]int(nil), s.any[t]...), s.named[t]...))
}

// Names reports the first item the expression places under the prefix of
// the transport, as it was typed, or "" when it places none there. A caller
// uses it to refuse an item for a transport the run does not scan.
func (s Selection) Names(t Transport) string {
	return s.firstItem[t]
}

// ParseSelection expands a comma-separated port expression that may name
// TCP, UDP and SCTP ports.
func ParseSelection(expr string) (Selection, error) {
	var sel Selection
	if strings.TrimSpace(expr) == "" {
		return sel, errors.New("no ports given")
	}
	current := scopeAny
	found := false
	for _, typed := range strings.Split(expr, ",") {
		typed = strings.TrimSpace(typed)
		if typed == "" {
			continue
		}
		item, next, err := splitPrefix(typed, current)
		if err != nil {
			return sel, err
		}
		current = next
		if err := sel.add(item, typed, current); err != nil {
			return sel, err
		}
		found = true
	}
	if !found {
		return sel, errors.New("no ports given")
	}
	return sel, nil
}

// splitPrefix takes the transport prefix off an item. It returns the rest
// of the item in lower case and the scope that holds from this item on.
func splitPrefix(typed string, current scope) (item string, next scope, err error) {
	item = strings.ToLower(typed)
	switch {
	case strings.HasPrefix(item, prefixSCTP):
		return strings.TrimSpace(strings.TrimPrefix(item, prefixSCTP)), scopeSCTP, nil
	case strings.HasPrefix(item, prefixTCP):
		return strings.TrimSpace(strings.TrimPrefix(item, prefixTCP)), scopeTCP, nil
	case strings.HasPrefix(item, prefixUDP):
		return strings.TrimSpace(strings.TrimPrefix(item, prefixUDP)), scopeUDP, nil
	}
	return item, current, nil
}

// add expands one item and files its ports under the scope it is in.
func (s *Selection) add(item, typed string, in scope) error {
	for t := range transports {
		if in != scopeAny && in != scopeOf[t] {
			continue
		}
		got, err := parseItem(item, typed, t)
		if err != nil {
			return err
		}
		if in == scopeAny {
			s.any[t] = append(s.any[t], got...)
			continue
		}
		s.named[t] = append(s.named[t], got...)
	}
	for t := range transports {
		if in == scopeOf[t] && s.firstItem[t] == "" {
			s.firstItem[t] = typed
		}
	}
	return nil
}

// TopOf returns the n most commonly found ports of a transport by RaadMap's
// ranking, in ascending order. SCTP has no ranking: its set is the ports
// IANA registers for it, and the first n of those in number order are
// given.
func TopOf(t Transport, n int) []int {
	switch t {
	case UDP:
		return TopUDP(n)
	case SCTP:
		all := SCTPRegistered()
		return all[:min(n, len(all))]
	}
	return Top(n)
}

// SCTPRegistered returns, in ascending order, every port the IANA registry
// assigns to a service over SCTP: the ports an SCTP INIT scan tries when
// none is named.
func SCTPRegistered() []int {
	return sortedUnique(portsOf(sctpRegistered))
}

// SCTPName returns the service the IANA registry assigns an SCTP port, or
// "" for a port it assigns none.
func SCTPName(port int) string {
	for _, kp := range sctpRegistered {
		if kp.Port == port {
			return kp.Reason
		}
	}
	return ""
}
