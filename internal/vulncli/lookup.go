package vulncli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// lookupHelp describes the lookup command.
const lookupHelp = `Lists the published vulnerabilities that may apply to one release of a
product, from the local index: known-exploited first, then by score. It
uses no network. -limit shortens the list from its end and never leaves
out a match known to be exploited.

Name the product as RaadMap reports it, then the version:

  raadmap vuln lookup OpenSSH 9.6p1
  raadmap vuln lookup Apache httpd 2.4.49

or give a CPE 2.3 name, with the version in it or after it:

  raadmap vuln lookup -cpe cpe:2.3:a:openbsd:openssh 9.6p1

Some vulnerabilities are published for one edition or build of a product
only (for example the enterprise edition), or only on one operating system.
Name it with -edition or -os to have them matched:

  raadmap vuln lookup -edition enterprise Grafana 10.4.0
  raadmap vuln lookup -os Debian OpenSSH 9.6p1

Otherwise such a record is counted and left out, with one exception: one
that is known to be exploited is listed all the same, with its condition
on a line of its own. A record published only for an operating system of
another family than the one named with -os is ruled out, and counted. It
is not a match. One that is known to be exploited is still listed, after
the matches under "Ruled out:", with its condition and what ruled it out:
a record known to be exploited is never absent from the answer.

A match whose published description names only client programs of the
product, or an optional module a server may not load, is listed after the
others under a line that says so, unless it is known to be exploited: those
come first whatever they name. When -limit leaves matches out, it keeps
those known to be exploited and then the highest scores, and the closing
lines say how many were left out and how many of them are of that kind.

A match is made from the product and version alone. A distribution may
have patched a fault without changing the version, so every match is a
lead to check, never a confirmed finding.`

// percent converts a probability to a percentage.
const percent = 100

// smallestShown is the smallest likelihood printed as a figure: 0.1 per
// cent, the last digit the figure shows. A smaller one is printed as
// "under 0.1%" instead of a misleading "0.0%".
const smallestShown = 0.001

// lookupReport is the machine-readable form of "vuln lookup".
type lookupReport struct {
	// Product and Version are what was asked about.
	Product string `json:"product,omitempty"`
	Version string `json:"version"`
	// CPE lists the product identifiers that were looked up.
	CPE []string `json:"cpe"`
	// Editions lists the edition and build words taken as true of the
	// product: the table's, then any given with -edition.
	Editions []string `json:"editions,omitempty"`
	// Covered reports whether the index was built for the product.
	Covered bool `json:"covered"`
	// Total is how many vulnerabilities matched. It counts the records
	// known to be exploited that are listed with a condition left open.
	Total int `json:"total"`
	// Conditional is how many more were left out because they apply only
	// together with a product, or only to an edition or build, that was
	// neither named nor ruled out, or because they name no release. None
	// of them is known to be exploited.
	Conditional int `json:"conditional"`
	// RuledOutTotal is how many more were ruled out because they are
	// published only for an operating system of another family than the
	// one named with -os. None of them is a match or part of Total.
	// RuledOutKnownExploited is how many of them are known to be
	// exploited, and RuledOut lists exactly those, each with its condition
	// and what ruled it out: a record known to be exploited is never
	// absent from the answer, and -limit does not shorten this list.
	RuledOutTotal          int               `json:"ruled_out_total"`
	RuledOutKnownExploited int               `json:"ruled_out_known_exploited"`
	RuledOut               []output.RuledOut `json:"ruled_out"`
	// Scoped is how many of Total carry a scope: their description places
	// them in the product's client programs or in an optional module.
	Scoped int `json:"scoped"`
	// KnownExploited is how many of Total are known to be exploited. All
	// of them are listed, whatever -limit says.
	KnownExploited int `json:"known_exploited"`
	// Vulnerabilities are the matches listed, in reporting order. There
	// are fewer than Total when -limit left some out.
	Vulnerabilities []output.Vulnerability `json:"vulnerabilities"`
	// IndexBuilt is when the index was built.
	IndexBuilt string `json:"index_built"`
}

// lookup runs "vuln lookup".
func (e env) lookup(args []string) int {
	fs := e.newFlags(commandLookup, "[flags] <product> <version> | -cpe <name> [version]", lookupHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	dbDir := fs.String("db", "", dbFlagHelp)
	cpeName := fs.String("cpe", "", "look up this CPE 2.3 name instead of a product name")
	system := fs.String("os", "", "operating system the product runs on, as RaadMap reports it (for example Debian); includes vulnerabilities published for that system only")
	edition := fs.String("edition", "", "edition or build of the product, as vulnerability records spell it (for example enterprise); comma-separated for several; includes vulnerabilities published for it only")
	limit := fs.Int("limit", vuln.DefaultLimit, "most vulnerabilities to list; 0 for all. Every match known to be exploited is listed whatever the limit")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if status, stop := parse(fs, args); stop {
		return status
	}
	if *limit < 0 {
		terminal.WriteLines(e.stderr, "raadmap vuln lookup: -limit must be 0 or more")
		return ExitUsage
	}
	products, err := table(*dbDir)
	if err != nil {
		return e.fail(err)
	}
	parts, err := components.ForDatabase(*dbDir)
	if err != nil {
		return e.fail(err)
	}
	subject, err := question(products, *cpeName, *system, *edition, fs.Args())
	if err != nil {
		terminal.WriteLinef(e.stderr, "raadmap vuln lookup: %v", err)
		return ExitUsage
	}
	indexDir, err := e.indexDir(*dir)
	if err != nil {
		return e.fail(err)
	}
	ix, err := vuln.Open(indexDir)
	if err != nil {
		return e.fail(err)
	}
	report := search(ix, subject, products, parts, *limit)
	if *asJSON {
		if err := output.WriteJSONDocument(e.stdout, report); err != nil {
			return e.fail(err)
		}
		return ExitOK
	}
	e.printLookup(report, ix.Manifest.Stale(e.now()))
	return ExitOK
}

// subject is what a lookup is about.
type subject struct {
	// product is the product name as given; empty for a CPE lookup.
	product string
	// version is the version as given.
	version string
	// names are the CPE 2.3 names to look up.
	names []string
	// editions are the edition and build words taken as true of the
	// product.
	editions []string
	// stated are the systems the product is said to run on, each named
	// on the command line with -os.
	stated []vuln.Source
}

// question works out what a lookup asks from its flags and arguments: the
// product and version, the operating system given with -os and the
// editions given with -edition. An error means the command line was wrong.
func question(products *cpe.Table, cpeName, system, edition string, args []string) (subject, error) {
	s, err := subjectFrom(products, cpeName, args)
	if err != nil {
		return subject{}, err
	}
	if s.stated, err = statedBy(products, system); err != nil {
		return subject{}, err
	}
	given, err := editionsFrom(edition)
	if err != nil {
		return subject{}, err
	}
	s.editions = vuln.AppendNew(s.editions, given)
	return s, nil
}

// subjectFrom works out what to look up from the command line.
func subjectFrom(products *cpe.Table, cpeName string, args []string) (subject, error) {
	if cpeName != "" {
		return subjectFromCPE(cpeName, args)
	}
	if len(args) < 2 {
		return subject{}, fmt.Errorf("give a product and a version, for example: raadmap vuln lookup OpenSSH 9.6p1")
	}
	s := subject{product: strings.Join(args[:len(args)-1], " "), version: args[len(args)-1]}
	entry, ok := products.Product(s.product)
	switch {
	case !ok:
		return subject{}, fmt.Errorf("%s is not a product RaadMap reports; use the name from a scan's output, or -cpe with a CPE 2.3 name", output.EchoQuoted(s.product))
	case len(entry.IDs) == 0:
		return subject{}, fmt.Errorf("%s has no product identifier (%s), so it cannot be looked up", output.EchoQuoted(s.product), entry.None)
	}
	for _, id := range entry.MatchIDs {
		s.names = append(s.names, cpe.ForRelease(id, s.version).String())
	}
	// A copy, so that words added with -edition never reach the table.
	s.editions = slices.Clone(entry.Editions)
	return s, nil
}

// subjectFromCPE reads a lookup given as a CPE name with an optional
// version after it.
func subjectFromCPE(cpeName string, args []string) (subject, error) {
	name, err := cpe.Parse(cpeName)
	if err != nil {
		return subject{}, err
	}
	s := subject{names: []string{name.String()}}
	switch len(args) {
	case 0:
		if name.Version == cpe.Any || name.Version == cpe.NotApplicable {
			return subject{}, fmt.Errorf("the CPE name has no version; add it to the name or give it after the name")
		}
		s.version = strings.ReplaceAll(name.Version, `\`, "")
		if name.Update != cpe.Any && name.Update != cpe.NotApplicable {
			s.version += strings.ReplaceAll(name.Update, `\`, "")
		}
	case 1:
		s.version = args[0]
	default:
		return subject{}, fmt.Errorf("with -cpe, give at most one more argument: the version")
	}
	return s, nil
}

// statedBy turns the -os flag into the systems a lookup takes as present:
// the identifiers of the named system, each with the name as the table
// spells it and no port, since the command line named it.
func statedBy(products *cpe.Table, system string) ([]vuln.Source, error) {
	if system == "" {
		return nil, nil
	}
	entry, ok := products.OS(system)
	if !ok || len(entry.IDs) == 0 {
		return nil, fmt.Errorf("%s is not an operating system name with a product identifier; see the operating_systems list in db/cpe.yaml", output.EchoQuoted(system))
	}
	var stated []vuln.Source
	for _, id := range entry.IDs {
		stated = append(stated, vuln.Source{Platform: id.String(), System: entry.Name})
	}
	return stated, nil
}

// platformsOf lists the identifiers of the systems named with -os.
func platformsOf(stated []vuln.Source) []string {
	var platforms []string
	for _, source := range stated {
		platforms = append(platforms, source.Platform)
	}
	return platforms
}

// maxEditions bounds how many words -edition may give.
const maxEditions = 16

// editionsFrom reads the -edition flag: comma-separated words, spelt as
// vulnerability records spell them. Upper case is accepted and lowered.
func editionsFrom(flagValue string) ([]string, error) {
	var editions []string
	for _, typed := range strings.Split(flagValue, ",") {
		typed = strings.TrimSpace(typed)
		word := strings.ToLower(typed)
		if word == "" {
			continue
		}
		if !cpe.IsEditionWord(word) {
			return nil, fmt.Errorf("-edition %s is not an edition word; use letters, digits, '-', '.', '_' and '+', for example enterprise", output.EchoQuoted(typed))
		}
		editions = vuln.AppendNew(editions, []string{word})
	}
	if len(editions) > maxEditions {
		return nil, fmt.Errorf("-edition takes at most %d words", maxEditions)
	}
	return editions, nil
}

// search looks the subject up under all of its names at once and returns
// one list in reporting order, cut to the limit without losing a match
// known to be exploited. products names the operating systems a condition
// mentions and parts gives each match its scope. limit is the flag's value:
// zero means all.
func search(ix *vuln.Index, s subject, products *cpe.Table, parts *components.Table, limit int) lookupReport {
	report := lookupReport{Product: s.product, Version: s.version, CPE: s.names, Editions: s.editions, IndexBuilt: stamp(ix.Manifest.Built),
		Vulnerabilities: []output.Vulnerability{}, RuledOut: []output.RuledOut{}}
	if limit == 0 {
		limit = vuln.NoLimit
	}
	result, err := ix.Lookup(vuln.Query{CPE: s.names[0], Also: s.names[1:], Version: s.version, Platforms: platformsOf(s.stated),
		Sources: s.stated, Editions: s.editions, Table: products, Unmet: vuln.UnmetByLookup, Limit: limit, Components: parts})
	if err != nil {
		// The names were built or parsed before the search, so this does
		// not happen; an empty report says nothing was found.
		return report
	}
	report.Covered, report.Total, report.Conditional = result.Covered, result.Total, result.Conditional
	report.RuledOutTotal, report.RuledOutKnownExploited = result.RuledOut, result.RuledOutKnownExploited
	if result.RuledOutListed != nil {
		report.RuledOut = result.RuledOutListed
	}
	report.Scoped, report.KnownExploited = result.Scoped, result.KnownExploited
	if result.Vulnerabilities != nil {
		report.Vulnerabilities = result.Vulnerabilities
	}
	return report
}
