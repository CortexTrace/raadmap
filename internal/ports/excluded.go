package ports

// Excluded holds the ports a run must never send to (--exclude-ports), by
// transport, ready to be asked about one port at a time at each place a
// probe is sent. The plan of a run builds it once from the expression, and
// the scan, host discovery and name lookup each ask it before they send, so
// a port the operator excluded is left alone by every path, whichever
// chose the port. The zero value holds no port.
type Excluded struct {
	ports [transports]map[int]struct{}
}

// Excluded returns the ports the selection names as a set to ask about,
// for a selection that names the ports never to send to.
func (s Selection) Excluded() Excluded {
	var e Excluded
	for t := range transports {
		list := s.For(t)
		if len(list) == 0 {
			continue
		}
		e.ports[t] = make(map[int]struct{}, len(list))
		for _, p := range list {
			e.ports[t][p] = struct{}{}
		}
	}
	return e
}

// Has reports whether port is excluded for transport t.
func (e Excluded) Has(t Transport, port int) bool {
	_, found := e.ports[t][port]
	return found
}

// First returns the first of the ports of a list that is not excluded for
// transport t, and false when every one is. A probe whose usual port is
// excluded takes the next of its candidates in this way.
func (e Excluded) First(t Transport, list ...int) (int, bool) {
	for _, p := range list {
		if !e.Has(t, p) {
			return p, true
		}
	}
	return 0, false
}

// Filter returns list without the ports excluded for transport t, in the
// same order. The list given is not changed.
func (e Excluded) Filter(t Transport, list []int) []int {
	out := make([]int, 0, len(list))
	for _, p := range list {
		if !e.Has(t, p) {
			out = append(out, p)
		}
	}
	return out
}
