package output

import (
	"fmt"
	"strconv"
	"strings"
)

// This file writes the route traced to an address (--traceroute) in the
// readable report: one line that says how it was traced, then one row for
// each hop with its distance, its round trip, its address and its names.

// routeSummary says how far the address is and how the route was traced,
// for the line above the hops: "3 hops, traced by TCP SYN to port 80". A
// route on which the address itself never answered says so.
func routeSummary(route Route) string {
	traced := "traced by " + route.TracedBy()
	if !route.Reached {
		return fmt.Sprintf("the address did not answer; %d %s answered, %s", len(route.Hops), plural(len(route.Hops), "hop", "hops"), traced)
	}
	return fmt.Sprintf("%d %s, %s", len(route.Hops), plural(len(route.Hops), "hop", "hops"), traced)
}

// noHopAnswer stands in the address column of a hop that did not answer.
const noHopAnswer = "no answer"

// hopCells are the cells of one hop's row: its distance, the round trip
// of its answer, its address and the first of its names.
func hopCells(hop Hop) []string {
	if hop.IP == "" {
		return []string{strconv.Itoa(hop.TTL), "", noHopAnswer}
	}
	cells := []string{strconv.Itoa(hop.TTL), hopRTTText(hop.RTTMS), bounded(hop.IP, textShortLimit*2)}
	if len(hop.Names) > 0 {
		cells[2] = bounded(hop.Names[0], textFieldLimit) + " (" + cells[2] + ")"
	}
	return cells
}

// route writes the route to an address, when one was traced.
func (t *textReport) route(h hostReport) {
	if h.Route == nil {
		return
	}
	t.blank()
	t.hanging(0, "Route: ", routeSummary(*h.Route))
	if len(h.Route.Hops) == 0 {
		return
	}
	header := []string{"HOP", "RTT", "ADDRESS"}
	rows := make([][]string, len(h.Route.Hops))
	for i, hop := range h.Route.Hops {
		rows[i] = hopCells(hop)
	}
	widths := columnWidths(header, rows)
	t.line(0, strings.TrimRight(alignRow(header, widths), " "))
	for _, row := range rows {
		t.line(0, strings.TrimRight(alignRow(row, widths), " "))
	}
}
