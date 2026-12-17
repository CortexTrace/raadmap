package scan

import "slices"

// This file lists, unasked, the few ports of a host that stand out in a
// scan whose answer is a map of a filter rather than a list of open ports.
// An ACK scan reports every port unfiltered or filtered, a window scan
// and a FIN-ACK scan most ports closed on most systems, and an IP protocol
// scan most protocols closed; listing only open ports would show little or
// nothing. So in those scans the ports in
// a host's most common state are counted and the rest, when there are few
// of them, are listed: the three ports a firewall lets through among a
// thousand it drops, or the one protocol that stayed silent among those
// the host refused.

// heldListed is the most ports of one state, for one host and transport,
// that are listed unasked. More than that and the state is only counted,
// as a scan that lists everything is no easier to read than one that lists
// nothing.
const heldListed = 25

// heldPort is a settled port not yet listed: its position in the scan's
// port list, its state and the reason it was given.
type heldPort struct {
	index  int
	state  portState
	reason string
}

// heldKey groups the held ports of one host by transport and state.
type heldKey struct {
	kind  portKind
	state portState
}

// heldGroup is the held ports of one transport and state: at most
// heldListed of them are kept, and count is how many there were.
type heldGroup struct {
	ports []heldPort
	count int
}

// mapsFilters reports whether a job's port belongs to a scan whose states
// map a filter, so that its unlisted ports are held for listHeld rather
// than only counted.
func (r *run) mapsFilters(j job) bool {
	switch j.kind {
	case kindTCP:
		switch r.s.cfg.Technique {
		case TechniqueACK, TechniqueWindow, TechniqueMaimon:
			return true
		}
		return false
	case kindProtocol:
		return true
	}
	return false
}

// hold keeps a settled port that was not listed, for listHeld to decide.
func (h *hostState) hold(kind portKind, p heldPort) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		h.held = make(map[heldKey]*heldGroup)
	}
	key := heldKey{kind: kind, state: p.state}
	group := h.held[key]
	if group == nil {
		group = &heldGroup{}
		h.held[key] = group
	}
	group.count++
	if len(group.ports) < heldListed {
		group.ports = append(group.ports, p)
	}
}

// takeHeld returns the ports to list unasked and forgets the rest. For each
// transport the state that holds the most ports is left out, unless another
// state holds as many, and so is any state with more than heldListed
// ports. The ports come in the order of the scan's port list.
func (h *hostState) takeHeld() []heldPort {
	h.mu.Lock()
	defer h.mu.Unlock()
	most := map[portKind]int{}
	ties := map[portKind]int{}
	for key, group := range h.held {
		switch {
		case group.count > most[key.kind]:
			most[key.kind], ties[key.kind] = group.count, 1
		case group.count == most[key.kind]:
			ties[key.kind]++
		}
	}
	var out []heldPort
	for key, group := range h.held {
		common := group.count == most[key.kind] && ties[key.kind] == 1
		if !common && group.count <= heldListed {
			out = append(out, group.ports...)
		}
	}
	h.held = nil
	slices.SortFunc(out, func(a, b heldPort) int { return a.index - b.index })
	return out
}

// listHeld lists, for each host, the held ports takeHeld picks. A caller
// who asked for open ports only (Config.OpenOnly) is shown none.
func (r *run) listHeld(live []*hostState) {
	for _, h := range live {
		held := h.takeHeld()
		if r.s.cfg.OpenOnly {
			continue
		}
		for _, p := range held {
			r.emitUnopened(r.jobAt(h, p.index, 0), p.state, p.reason)
		}
	}
}
