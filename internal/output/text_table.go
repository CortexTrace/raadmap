package output

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes the table of an address's ports in the text report.

// Headings of the port table's columns.
const (
	columnPort = "PORT"
	// columnProtocol heads the first column instead when every row is an
	// IP protocol (-sO), whose number is no port.
	columnProtocol = "PROTOCOL"
	columnState    = "STATE"
	columnReason   = "REASON"
	columnService  = "SERVICE"
	columnVersion  = "VERSION"
	// columnGap separates two columns.
	columnGap = "  "
)

// tableHeader names the columns of the port table: PORT, STATE, SERVICE and
// VERSION, with REASON after STATE when reasons are asked for. A table of
// IP protocols alone heads its first column PROTOCOL.
func tableHeader(reasons, protocols bool) []string {
	first := columnPort
	if protocols {
		first = columnProtocol
	}
	if reasons {
		return []string{first, columnState, columnReason, columnService, columnVersion}
	}
	return []string{first, columnState, columnService, columnVersion}
}

// protocolsOnly reports whether every record is of an IP protocol.
func protocolsOnly(records []Record) bool {
	for _, rec := range records {
		if rec.Protocol != ProtocolIP {
			return false
		}
	}
	return len(records) > 0
}

// table writes the aligned table of one address's ports and, unless the
// report is brief, the detail of each port beneath its row. A row wider
// than the report has its last column, the version, continued on further
// lines under that column (see printer.tableRow); the other columns are
// never broken.
func (t *textReport) table(h hostReport) {
	if len(h.Records) == 0 {
		return
	}
	header := tableHeader(t.opts.Reasons, protocolsOnly(h.Records))
	rows := make([][]string, len(h.Records))
	for i, rec := range h.Records {
		rows[i] = tableRow(t.report.Scan, rec, t.opts.Reasons)
	}
	widths := columnWidths(header, rows)
	t.blank()
	t.styledLine(0, colour.Label, alignRow(header, widths))
	for i, rec := range h.Records {
		t.tableRow(rows[i], rowStyles(rec, t.opts.Reasons), widths)
		if t.opts.Detail != DetailBrief {
			t.portDetail(rec)
		}
	}
}

// tableRow builds the cells of one port's row, in the order of tableHeader,
// for a scan of the given type.
func tableRow(scan string, rec Record, reasons bool) []string {
	row := []string{
		fmt.Sprintf("%d/%s", rec.Port, bounded(rec.Protocol, textShortLimit)),
		bounded(rec.State, textShortLimit),
	}
	if reasons {
		row = append(row, bounded(reasonText(scan, rec), textShortLimit))
	}
	return append(row,
		bounded(serviceLabel(rec, tlsTunnelText), textShortLimit),
		bounded(versionText(rec), textFieldLimit))
}

// rowStyles gives the style of each cell of a port's row, in the order of
// tableHeader: the state in the colour of the state, the name of the
// service in bold, and the port, the reason and the version plain. A
// service that was not identified is plain too, whether the column shows
// "unknown" or a guess from the port's number: bold is for a name the
// service gave.
func rowStyles(rec Record, reasons bool) []colour.Style {
	styles := []colour.Style{colour.Plain, stateStyle(rec.State)}
	if reasons {
		styles = append(styles, colour.Plain)
	}
	service := colour.Service
	if rec.Service == "" || rec.Service == ServiceUnknown {
		service = colour.Plain
	}
	return append(styles, service, colour.Plain)
}

// stateStyle is the style of a port's state: green for open, red for
// closed, and yellow for filtered and for a port that is open or filtered.
// Any other word is plain.
func stateStyle(state string) colour.Style {
	switch state {
	case StateOpen:
		return colour.Open
	case StateClosed:
		return colour.Closed
	case StateFiltered, StateOpenFiltered:
		return colour.Uncertain
	}
	return colour.Plain
}

// reasonText is why a port is in its state: the reason the scanner recorded
// or, when it recorded none, the one its state implies.
func reasonText(scan string, rec Record) string {
	if rec.Reason != "" {
		return rec.Reason
	}
	return stateReason(scan, rec.State, rec.Protocol)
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

// alignParts is alignRow for a row that is painted: the cells as pieces,
// each in its style, with the padding and the gap after a cell as plain
// pieces. Joined, the pieces are the row alignRow gives, but for spaces at
// its end.
func alignParts(cells []string, styles []colour.Style, widths []int) []part {
	pieces := make([]part, 0, len(cells)*2)
	for column, cell := range cells {
		pieces = append(pieces, styled(styles[column], cell))
		if column < len(widths) {
			pieces = append(pieces, plain(strings.Repeat(" ", widths[column]-utf8.RuneCountInString(cell))+columnGap))
		}
	}
	return pieces
}

// lastColumnStart returns the column the last cell of a row starts in: the
// widths of the columns before it and the gaps between them.
func lastColumnStart(widths []int) int {
	start := 0
	for _, width := range widths {
		start += width + len(columnGap)
	}
	return start
}
