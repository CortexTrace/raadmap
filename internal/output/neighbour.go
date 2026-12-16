package output

// This file holds what every format needs to know about a Neighbour: which
// of the ways a device was found show that it answered during the scan, and
// how a device is named in a list.

// answerPhrases says, for each way a device can answer local network
// discovery, what shows that it is up.
var answerPhrases = map[string]string{
	MethodNeighbourTable: "it answered address resolution",
	MethodEcho:           "it answered an echo request",
	MethodDatagram:       "it answered a datagram",
	MethodMulticast:      "it answered a multicast query",
}

// localAnswer returns the first way the device answered local network
// discovery during the scan, as a Method constant, or "" when it answered
// none: a connection is an answer of another kind, and an entry held in the
// neighbour table from before the scan is no answer at all.
func localAnswer(n *Neighbour) string {
	if n == nil {
		return ""
	}
	for _, method := range n.Methods {
		if _, answers := answerPhrases[method]; answers {
			return method
		}
	}
	return ""
}

// heldFromEarlier reports whether all that is known of the device is that
// the operating system held its hardware address from before the scan.
func heldFromEarlier(n *Neighbour) bool {
	if n == nil {
		return false
	}
	for _, method := range n.Methods {
		if method == MethodNeighbourCache {
			return true
		}
	}
	return false
}

// deviceNames lists the names an address goes by, without repeats: the
// names it resolves back to, then the names the device itself gave.
func deviceNames(h Host) []string {
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, name := range h.ReverseNames {
		add(name)
	}
	if h.Neighbour != nil {
		for _, name := range h.Neighbour.Names {
			add(name.Name)
		}
	}
	return names
}
