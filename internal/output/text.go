package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/cortextrace/raadmap/internal/colour"
)

// TextDetail is how much the text report prints under each port.
type TextDetail int

// Levels of detail for TextOptions.Detail.
const (
	// DetailStandard is the default: under each port, what the service states
	// (SSH algorithms, web page and headers, TLS and certificate), its product
	// identifiers, the vulnerabilities that may apply, and what an
	// unidentified service answered. Long lists are cut to a stated length.
	DetailStandard TextDetail = iota
	// DetailBrief prints the table of ports alone, with nothing under a port.
	DetailBrief
	// DetailFull prints everything DetailStandard does with no list cut
	// short, and adds why each port is in its state, the database entry that
	// matched, and the answer the identification came from.
	DetailFull
)

// Defaults and limits of the text report.
const (
	// DefaultTextWidth is the column long values wrap at: the width of a
	// standard terminal, so the report reads the same in a terminal window
	// left at its usual size, in a file and on a page that shows it.
	DefaultTextWidth = 80
	// DefaultMaxVulnerabilities is how many vulnerabilities DetailStandard
	// lists under one port before it says how many more there are.
	DefaultMaxVulnerabilities = 10
	// DefaultMaxSilentHosts is how many addresses that did not answer
	// DetailStandard and DetailBrief list one by one. When a scan has more,
	// they are counted in the totals instead, so the report of a wide range
	// is not buried under addresses with nothing to say.
	DefaultMaxSilentHosts = 10
	// textFieldLimit is the most characters printed of one field a service
	// supplied, such as a page title.
	textFieldLimit = 200
	// textShortLimit is the most characters printed of a value that belongs
	// in a narrow table column, such as a state or a service name.
	textShortLimit = 40
	// textCommandLimit is the most characters printed of the command line.
	textCommandLimit = 500
	// textListLimit is the most items DetailStandard prints of one list.
	textListLimit = 40
	// textTimeLayout is how the report writes a moment.
	textTimeLayout = "2006-01-02 15:04:05 MST"
	// tlsTunnelText is put before a service that runs inside TLS.
	tlsTunnelText = "tls/"
)

// TextOptions chooses how much the text report prints. The zero value is the
// default WriteReport uses.
type TextOptions struct {
	// Detail picks how much is printed under each port; the zero value is
	// DetailStandard.
	Detail TextDetail
	// Width is the column long values wrap at; zero means DefaultTextWidth.
	Width int
	// MaxVulnerabilities caps the vulnerabilities listed under one port. Zero
	// means the level's own choice (DefaultMaxVulnerabilities at
	// DetailStandard, every one at DetailFull); a negative number lists
	// every one.
	MaxVulnerabilities int
	// MaxSilentHosts caps the addresses that did not answer and have no
	// port to list which still get a heading of their own. When a scan has
	// more than the cap, none of them is listed and the totals say how many
	// were left out. Zero means the level's own choice
	// (DefaultMaxSilentHosts at DetailStandard and DetailBrief, every one
	// at DetailFull); a negative number lists every one.
	MaxSilentHosts int
	// Reasons adds a REASON column to the table of ports, saying why each
	// port is in its state, and says why each address is counted as up.
	Reasons bool
	// Colour paints the report for a terminal: each area in its colour
	// (see internal/colour). The zero value writes plain text, which is
	// what a file gets. The words are the same either way.
	Colour colour.Palette
	// FollowsEarlier reports that the report is added to a file that
	// already holds one (--append-output). A blank line is then written
	// first, to keep the two reports apart.
	FollowsEarlier bool
}

// width is the wrapping column in force.
func (o TextOptions) width() int {
	if o.Width > 0 {
		return o.Width
	}
	return DefaultTextWidth
}

// listLimit is how many items of a list are printed; zero means all of them.
func (o TextOptions) listLimit() int {
	if o.Detail == DetailFull {
		return 0
	}
	return textListLimit
}

// vulnerabilityLimit is how many vulnerabilities are listed under one port;
// zero means all of them.
func (o TextOptions) vulnerabilityLimit() int {
	switch {
	case o.MaxVulnerabilities > 0:
		return o.MaxVulnerabilities
	case o.MaxVulnerabilities < 0, o.Detail == DetailFull:
		return 0
	default:
		return DefaultMaxVulnerabilities
	}
}

// silentHostLimit is how many addresses that did not answer are listed one
// by one; zero means all of them.
func (o TextOptions) silentHostLimit() int {
	switch {
	case o.MaxSilentHosts > 0:
		return o.MaxSilentHosts
	case o.MaxSilentHosts < 0, o.Detail == DetailFull:
		return 0
	default:
		return DefaultMaxSilentHosts
	}
}

// textReport writes the text report of one scan.
type textReport struct {
	*printer
	opts   TextOptions
	report Report
}

// WriteText writes the readable report: a heading, then for each address its
// names, whether it answered, a table of its ports with the detail of each
// service beneath, and its operating system; then a table of the devices
// found on the local network, when there are any, and the totals. Every
// value is sanitised (see Sanitise) and every line is checked before it is
// written (see Printable), so the report is safe to print on a terminal
// whatever the scanned services and devices sent. With TextOptions.Colour
// the areas of the report are painted, after that check and by the writer
// alone (see printer).
func WriteText(w io.Writer, r Report, o TextOptions) error {
	t := &textReport{printer: newPrinter(w, o.width(), o.Colour), opts: o, report: r}
	hosts := groupByHost(r)
	listed, unlisted := t.listedHosts(hosts)
	if o.FollowsEarlier {
		t.blank()
	}
	t.heading()
	for _, h := range listed {
		t.host(h)
	}
	t.devices(hosts)
	t.footer(hosts, unlisted)
	return t.flush()
}

// silent reports whether an address has nothing to show but that it did not
// answer: it is not up, none of its ports is listed and local network
// discovery learned nothing of it.
func (h hostReport) silent() bool {
	return !h.Up && len(h.Records) == 0 && h.Neighbour == nil
}

// listedHosts returns the addresses that get a heading of their own, in scan
// order, and how many were left out (see withoutSilent and
// TextOptions.MaxSilentHosts).
func (t *textReport) listedHosts(hosts []hostReport) (listed []hostReport, unlisted int) {
	return withoutSilent(hosts, t.opts.silentHostLimit())
}

// withoutSilent returns the addresses a report describes one by one, in
// scan order, and how many it leaves out. Addresses that did not answer are
// left out, all of them, when there are more than limit; a limit of zero
// keeps every address. The readable report and the HTML report share it, so
// the two list the same addresses.
func withoutSilent(hosts []hostReport, limit int) (listed []hostReport, unlisted int) {
	silent := 0
	for _, h := range hosts {
		if h.silent() {
			silent++
		}
	}
	if limit == 0 || silent <= limit {
		return hosts, 0
	}
	listed = make([]hostReport, 0, len(hosts)-silent)
	for _, h := range hosts {
		if !h.silent() {
			listed = append(listed, h)
		}
	}
	return listed, silent
}

// heading writes the lines that open the report.
func (t *textReport) heading() {
	t.styledLine(0, colour.Heading, joinNonEmpty(" ", programName, bounded(t.report.Version, textShortLimit), "scan report"))
	if !t.report.Started.IsZero() {
		t.labelled(0, "Started: ", t.report.Started.Format(textTimeLayout))
	}
	if len(t.report.Args) > 0 {
		t.labelled(0, "Command: ", bounded(commandLine(t.report.Args), textCommandLimit))
	}
}

// listText joins a list for a sentence, saying how many items were left out.
func listText(items []string, omitted int) string {
	text := strings.Join(items, ", ")
	if omitted > 0 {
		text = joinNonEmpty(", ", text, fmt.Sprintf("and %d more", omitted))
	}
	return text
}
