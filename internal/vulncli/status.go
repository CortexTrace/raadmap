package vulncli

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// statusHelp describes the status command.
const statusHelp = `Shows when the local vulnerability index was built, what was downloaded
into it and how many products and vulnerabilities it covers. It reads the
index directory only and uses no network. The exit status is 1 when there
is no finished index.`

// maxDetailLen bounds a source's own statement when it is printed.
const maxDetailLen = 120

// tabPadding is the space between printed columns.
const tabPadding = 2

// statusReport is the machine-readable form of "vuln status".
type statusReport struct {
	// Dir is the index directory.
	Dir string `json:"dir"`
	// Present reports whether a finished index is there.
	Present bool `json:"present"`
	// Stale reports that the index is older than vuln.StaleAfter.
	Stale bool `json:"stale,omitempty"`
	// Manifest describes the index, when Present.
	Manifest *vuln.Manifest `json:"manifest,omitempty"`
	// Interrupted describes an update that can be continued, if any.
	Interrupted *interruptedReport `json:"interrupted,omitempty"`
}

// interruptedReport is an interrupted update in a statusReport.
type interruptedReport struct {
	// Started is when the interrupted update began.
	Started time.Time `json:"started"`
	// Done and Total count the products it had finished.
	Done  int `json:"done"`
	Total int `json:"total"`
}

// status runs "vuln status".
func (e env) status(args []string) int {
	fs := e.newFlags(commandStatus, "[flags]", statusHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if status, stop := parse(fs, args); stop {
		return status
	}
	if fs.NArg() > 0 {
		terminal.WriteLinef(e.stderr, "raadmap vuln status: unexpected argument %s", output.EchoQuoted(fs.Arg(0)))
		return ExitUsage
	}
	indexDir, err := e.indexDir(*dir)
	if err != nil {
		return e.fail(err)
	}
	report := statusReport{Dir: indexDir}
	manifest, err := vuln.ReadManifest(indexDir)
	switch {
	case err == nil:
		report.Present, report.Manifest, report.Stale = true, &manifest, manifest.Stale(e.now())
	case !errors.Is(err, vuln.ErrNoIndex):
		return e.fail(err)
	}
	if pending, ok := vuln.ReadPending(indexDir); ok {
		report.Interrupted = &interruptedReport{Started: pending.Started, Done: pending.Done, Total: pending.Total}
	}
	if *asJSON {
		if err := output.WriteJSONDocument(e.stdout, report); err != nil {
			return e.fail(err)
		}
	} else {
		e.printStatus(report)
	}
	if !report.Present {
		return ExitFailed
	}
	return ExitOK
}

// printStatus writes the readable form of a status report.
func (e env) printStatus(report statusReport) {
	terminal.WriteLinef(e.stdout, "Vulnerability index: %s", output.Echo(report.Dir))
	if report.Present {
		terminal.WriteText(e.stdout, statusTable(*report.Manifest, e.now()))
		if report.Stale {
			terminal.WriteLinef(e.stdout, "The index is more than %d days old. Run \"raadmap vuln update\" to refresh it.", int(vuln.StaleAfter.Hours()/hoursPerDay))
		}
	} else {
		terminal.WriteLines(e.stdout, "  No finished index here yet. Run \"raadmap vuln update\" to build one.")
	}
	if report.Interrupted != nil {
		terminal.WriteLinef(e.stdout, "An update started %s was interrupted after %d of %s. Run \"raadmap vuln update\" to continue it.",
			stamp(report.Interrupted.Started), report.Interrupted.Done, plural(report.Interrupted.Total, "product identifier"))
	}
	if report.Present {
		terminal.WriteLines(e.stdout, "")
		for _, notice := range vuln.Notices() {
			terminal.WriteLines(e.stdout, notice)
		}
	}
}

// statusTable lays out what a finished index holds, one fact to a line and
// the facts in columns: when it was built, what it covers, its size, and
// each source with its address. The table is laid out in memory and its
// lines then leave through the one writer. Every word of it that RaadMap
// did not write (a source's name, detail and address) is cleaned first, so
// no value holds a line break and each fact stays on its line. A source
// that states no detail of its own has no cell for one, so its line ends
// with its last word and not with the space between two columns.
func statusTable(m vuln.Manifest, now time.Time) string {
	var table strings.Builder
	w := tabwriter.NewWriter(&table, 0, 0, tabPadding, ' ', 0)
	fmt.Fprintf(w, "  built\t%s (%s ago)\n", stamp(m.Built), age(now.Sub(m.Built)))
	fmt.Fprintf(w, "  covers\t%s for %s\n", plural(m.Vulnerabilities, "vulnerability"), plural(len(m.Products), "product identifier"))
	fmt.Fprintf(w, "  size\t%s bytes\n", thousands(int(m.DataBytes)))
	for _, source := range m.Sources {
		fmt.Fprintf(w, "  %s\t%s, fetched %s", vuln.Clipped(source.Name, maxEchoLen), plural(source.Records, "record"), stamp(source.Fetched))
		if detail := vuln.Clipped(source.Detail, maxDetailLen); detail != "" {
			fmt.Fprintf(w, "\t%s", detail)
		}
		fmt.Fprintf(w, "\n  \t%s\n", vuln.Clipped(source.URL, maxDetailLen))
	}
	_ = w.Flush()
	return table.String()
}

// hoursPerDay converts a duration to days.
const hoursPerDay = 24

// age prints a duration in the largest fitting unit: days, hours or
// minutes.
func age(d time.Duration) string {
	switch {
	case d < 0:
		return "0 minutes"
	case d >= hoursPerDay*time.Hour:
		return plural(int(d.Hours()/hoursPerDay), "day")
	case d >= time.Hour:
		return plural(int(d.Hours()), "hour")
	default:
		return plural(int(d.Minutes()), "minute")
	}
}

// plural prints a count with its unit, in the plural unless the count is
// one: "1 record", "1,234 records", "2 vulnerabilities", "2 days".
func plural(n int, unit string) string {
	switch {
	case n == 1:
		return "1 " + unit
	case endsInConsonantY(unit):
		return thousands(n) + " " + strings.TrimSuffix(unit, "y") + "ies"
	default:
		return thousands(n) + " " + unit + "s"
	}
}

// endsInConsonantY reports whether a word ends in "y" after a consonant,
// which is when its plural ends in "ies".
func endsInConsonantY(word string) bool {
	const minLen = 2
	if len(word) < minLen || !strings.HasSuffix(word, "y") {
		return false
	}
	return !strings.ContainsRune("aeiou", rune(word[len(word)-minLen]))
}
