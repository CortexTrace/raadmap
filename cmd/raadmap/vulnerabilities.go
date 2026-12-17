package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// vulnCommand is the first argument that hands the rest of the command line
// to the vulnerability commands (update, status, lookup).
const vulnCommand = "vuln"

// What the closing notes about vulnerability matching are made with; their
// words are in notes.go.
const (
	// staleDateLayout is how the note about an old index writes its date.
	staleDateLayout = "2006-01-02"
	// uncoveredListLimit is how many products the index was not built for
	// are named before the rest are only counted.
	uncoveredListLimit = 5
)

// matcher adds to a finished scan what is known about the products it
// found: their product identifiers and, from the local index, the published
// vulnerabilities that may apply. It reads files on this machine only;
// nothing about a target is sent anywhere. A nil matcher adds nothing.
type matcher struct {
	// table maps product names to product identifiers.
	table *cpe.Table
	// parts lists each product's programs and modules, from which a
	// vulnerability's scope is read.
	parts *components.Table
	// index is the local vulnerability index, or nil when there is none to
	// use.
	index *vuln.Index
	// indexFault is why an index that was looked for cannot be used, in
	// the words of whatever reported it. It is empty when index is set,
	// and when there is no index because none was built.
	indexFault string
	// limit is the most vulnerabilities listed for one port, as
	// vuln.AnnotateOptions takes it: zero for the default, vuln.NoLimit
	// for every match.
	limit int
	// now reads the clock, for the age of the index.
	now func() time.Time
}

// newMatcher prepares matching for a plan, or returns nil when the plan
// does not ask for it. It is called before the scan, so a product table
// that cannot be read stops the run at once rather than after it.
func newMatcher(plan *cli.Plan) (*matcher, error) {
	if !plan.MatchVulnerabilities {
		return nil, nil
	}
	table, err := identifierTable(plan.DBDir)
	if err != nil {
		return nil, err
	}
	parts, err := components.ForDatabase(plan.DBDir)
	if err != nil {
		return nil, err
	}
	m := &matcher{table: table, parts: parts, limit: annotateLimit(plan.VulnLimit), now: time.Now}
	m.openIndex()
	return m, nil
}

// annotateLimit turns the plan's limit, where zero means every match, into
// the one vuln.AnnotateOptions takes.
func annotateLimit(planLimit int) int {
	if planLimit == 0 {
		return vuln.NoLimit
	}
	return planLimit
}

// identifierTable returns the product identifier table: the built-in one,
// or the one in a fingerprint directory given with -db. A directory that
// holds fingerprints and no table uses the built-in one.
func identifierTable(dbDir string) (*cpe.Table, error) {
	if dbDir == "" {
		return cpe.Default()
	}
	table, err := cpe.Load(os.DirFS(dbDir))
	if errors.Is(err, fs.ErrNotExist) {
		return cpe.Default()
	}
	return table, err
}

// openIndex opens the local index in its usual place. Having none is not an
// error: the scan's results then carry product identifiers only, and the
// report says how to build one.
func (m *matcher) openIndex() {
	dir, err := vuln.DefaultDir()
	if err != nil {
		m.indexFault = err.Error()
		return
	}
	index, err := vuln.Open(dir)
	switch {
	case err == nil:
		m.index = index
	case errors.Is(err, vuln.ErrNoIndex):
		// None was built. That is no fault: the note says how to build
		// one (see addNoIndexNote).
	default:
		m.indexFault = err.Error()
	}
}

// annotate fills the report's records with product identifiers and
// vulnerabilities, its hosts with operating system identifiers, and adds
// the closing notes about matching.
func (m *matcher) annotate(report *output.Report) {
	if m == nil {
		return
	}
	summary := vuln.Annotate(report.Records, m.table, m.index, vuln.AnnotateOptions{Limit: m.limit, Components: m.parts})
	vuln.AnnotateHosts(report.Stats.HostDetails, m.table)
	m.addNotes(report, summary)
}

// addNotes adds the closing notes of a scan to its report: with no index,
// how to build one or why the one found cannot be used; with one, what a
// reader needs to know to judge the matches.
func (m *matcher) addNotes(report *output.Report, summary vuln.Summary) {
	if m.index == nil {
		m.addNoIndexNote(report)
		return
	}
	manifest := m.index.Manifest
	if manifest.Stale(m.now()) {
		report.AddNotef(staleIndexNote, manifest.Built.Format(staleDateLayout), int(vuln.StaleAfter.Hours())/hoursPerDay)
	}
	if n := len(summary.Uncovered); n > 0 {
		report.AddNotef(uncoveredNote, n, listSome(summary.Uncovered, uncoveredListLimit))
	}
	addConditionNotes(report, summary)
	if summary.Truncated > 0 {
		report.AddNotef(truncatedNote, m.limitInForce(), summary.Truncated, summary.Omitted, summary.OmittedScoped)
	}
	if summary.Vulnerabilities > 0 || summary.RuledOutKnownExploited > 0 {
		// The report shows the sources' data: a match, or a record ruled
		// out that is listed because it is known to be exploited.
		addSourceNotices(report, manifest)
	}
}

// addNoIndexNote adds the one note of a scan that had no index to match
// against: how to build one, or why the one found cannot be used.
func (m *matcher) addNoIndexNote(report *output.Report) {
	if m.indexFault == "" {
		report.AddNotef(noIndexNote)
		return
	}
	report.AddNotef(unusableIndexNote, m.indexFault)
}

// addConditionNotes says what became of the records published under a
// condition: only together with another product such as one operating
// system, only for one edition or build, or with no release named. One note
// for those listed because they are known to be exploited, one for those
// left out, and one for those the scan ruled out, which says that each of
// them that is known to be exploited is listed under its port all the same.
func addConditionNotes(report *output.Report, summary vuln.Summary) {
	if summary.Conditioned > 0 {
		report.AddNotef(conditionedNote, summary.Conditioned)
	}
	if summary.Conditional > 0 {
		report.AddNotef(conditionalNote, summary.Conditional)
	}
	switch {
	case summary.RuledOut == 0:
	case summary.RuledOutKnownExploited == 0:
		report.AddNotef(ruledOutNote, summary.RuledOut)
	default:
		report.AddNotef(ruledOutExploitedNote, summary.RuledOut, summary.RuledOutKnownExploited)
	}
}

// limitInForce is the limit for one port the scan applied.
func (m *matcher) limitInForce() int {
	if m.limit == 0 {
		return vuln.DefaultLimit
	}
	return m.limit
}

// hoursPerDay turns the age limit of an index into days.
const hoursPerDay = 24

// addSourceNotices adds the notices the sources of the index ask a program
// that shows their data to show, for the sources this index was built from.
// Each is a closing note like any other, and is recorded as a notice too
// (output.Report.SourceNotices) for the format that sets the notices apart.
func addSourceNotices(report *output.Report, manifest vuln.Manifest) {
	first := len(report.Notes)
	report.AddNotef(vuln.NVDNotice)
	if _, ok := manifest.Source(vuln.SourceKEV); ok {
		report.AddNotef(vuln.KEVNotice)
	}
	if _, ok := manifest.Source(vuln.SourceEPSS); ok {
		report.AddNotef(vuln.EPSSNotice)
	}
	report.SourceNotices = slices.Clone(report.Notes[first:])
}

// listSome joins the first limit items and says how many more there are.
func listSome(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}
