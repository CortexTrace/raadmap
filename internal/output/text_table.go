package output

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// This file writes the table of an address's ports in the text report.

// Headings of the port table's columns.
const (
	columnPort    = "PORT"
	columnState   = "STATE"
	columnReason  = "REASON"
	columnService = "SERVICE"
	columnVersion = "VERSION"
	// columnGap separates two columns.
	columnGap = "  "
)

// tableHeader names the columns of the port table: PORT, STATE, SERVICE and
// VERSION, with REASON after STATE when reasons are asked for.
func tableHeader(reasons bool) []string {
	if reasons {
		return []string{columnPort, columnState, columnReason, columnService, columnVersion}
	}
	return []string{columnPort, columnState, columnService, columnVersion}
}

// table writes the aligned table of one address's ports and, unless the
// report is brief, the detail of each port beneath its row.
func (t *textReport) table(h hostReport) {
	if len(h.Records) == 0 {
		return
	}
	header := tableHeader(t.opts.Reasons)
	rows := make([][]string, len(h.Records))
	for i, rec := range h.Records {
		rows[i] = tableRow(rec, t.opts.Reasons)
	}
	widths := columnWidths(header, rows)
	t.blank()
	t.line(0, alignRow(header, widths))
	for i, rec := range h.Records {
		t.line(0, alignRow(rows[i], widths))
		if t.opts.Detail != DetailBrief {
			t.portDetail(rec)
		}
	}
}

// tableRow builds the cells of one port's row, in the order of tableHeader.
func tableRow(rec Record, reasons bool) []string {
	row := []string{
		fmt.Sprintf("%d/%s", rec.Port, bounded(rec.Protocol, textShortLimit)),
		bounded(rec.State, textShortLimit),
	}
	if reasons {
		row = append(row, bounded(reasonText(rec), textShortLimit))
	}
	return append(row,
		bounded(serviceLabel(rec, tlsTunnelText), textShortLimit),
		bounded(versionText(rec), textFieldLimit))
}

// reasonText is why a port is in its state: the reason the scanner recorded
// or, when it recorded none, the one its state implies.
func reasonText(rec Record) string {
	if rec.Reason != "" {
		return rec.Reason
	}
	return stateReason(rec.State)
}

// columnWidths returns the width of each column but the last: the widest of
// its heading and its cells. The last column is never padded.
func columnWidths(header []string, rows [][]string) []int {
	widths := make([]int, len(header)-1)
	for column := range widths {
		widths[column] = utf8.RuneCountInString(header[column])
		for _, row := range rows {
			widths[column] = max(widths[column], utf8.RuneCountInString(row[column]))
		}
	}
	return widths
}

// alignRow joins the cells of a row, padding all but the last to its column's
// width.
func alignRow(cells []string, widths []int) string {
	var b strings.Builder
	for column, cell := range cells {
		b.WriteString(cell)
		if column < len(widths) {
			b.WriteString(strings.Repeat(" ", widths[column]-utf8.RuneCountInString(cell)))
			b.WriteString(columnGap)
		}
	}
	return strings.TrimRight(b.String(), " ")
}
