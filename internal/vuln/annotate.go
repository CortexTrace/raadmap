package vuln

import (
	"slices"
	"sort"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// AnnotateOptions tune Annotate.
type AnnotateOptions struct {
	// Limit is the most vulnerabilities listed on one record. Zero means
	// DefaultLimit; NoLimit, or any negative number, means no limit. Every
	// match known to be exploited is listed whatever the limit.
	Limit int
	// Components is the table of each product's programs and modules,
	// from which each vulnerability's scope is read. Nil gives no scope.
	Components *components.Table
}

// Summary says what Annotate did, for the scan's closing lines.
type Summary struct {
	// Identified is how many records were given an identifier: of their
	// product, of their front server or of the operating system they state.
	Identified int
	// Checked is how many records had a product with a version to check
	// against the index.
	Checked int
	// Matched is how many records were given at least one vulnerability.
	Matched int
	// Vulnerabilities is how many vulnerabilities were listed in all, and
	// KnownExploited how many of them are known to be exploited. Every
	// match known to be exploited is listed, so that count is of all of
	// them.
	Vulnerabilities int
	KnownExploited  int
	// Scoped is how many of the vulnerabilities listed carry a scope: their
	// description places them in the product's client programs or in an
	// optional module, not in the service itself.
	Scoped int
	// Truncated is how many records matched more than the limit allowed
	// to be listed. Omitted is how many matches those records leave out in
	// all, and OmittedScoped how many of the omitted carry a scope. None of
	// the omitted is known to be exploited.
	Truncated     int
	Omitted       int
	OmittedScoped int
	// Conditioned is how many of the vulnerabilities listed carry a
	// condition the scan left open (output.Vulnerability.Condition). Each
	// is known to be exploited, which is why it is listed.
	Conditioned int
	// Conditional is how many vulnerabilities were left out, over all
	// records, because they are published as applying only together with
	// another product, or only to one edition or build, that the scan
	// neither established nor ruled out, or because they name no release.
	// None of them is known to be exploited: such a record is listed with
	// its condition stated. It is the sum of every record's Conditional
	// (output.Record.Conditional), which the JSON lines and the XML carry.
	Conditional int
	// RuledOut is how many were ruled out, over all records, because they
	// are published only for an operating system of another family than
	// the address's services state. RuledOutKnownExploited is how many of
	// those are known to be exploited: each of them is listed under its
	// record as ruled out (output.Record.RuledOut), and is counted in
	// neither Vulnerabilities nor KnownExploited. The two are the sums of
	// every record's RuledOutTotal and RuledOutKnownExploited.
	RuledOut               int
	RuledOutKnownExploited int
	// Uncovered lists the product identifiers that had a version but that
	// the index was not built for, sorted. Updating the index adds them.
	Uncovered []string
}

// Annotate fills CPE and Vulnerabilities on every record that names
// something the table knows. It reads only the table and the index, both
// local: nothing about the records leaves the machine.
//
// CPE is filled from the table alone, so it is set even when ix is nil. It
// lists the identifiers of the record's product, then of its front server
// (Record.Via), then of the operating system the service states (Record.OS).
//
// Vulnerabilities needs an index and a version: a product with no version
// is given identifiers and nothing else, because a list of every fault a
// product ever had would say nothing about the service scanned. A front
// server that stated its version is matched like the product behind it,
// and on such a record every vulnerability says which product it is for
// (output.Vulnerability.Product).
//
// Every vulnerability listed has Confirmed false and Match set to
// output.MatchVersion, but for a record known to be exploited that names
// no release, which no version was held against: it has Match set to
// output.MatchProduct. A vulnerability published as applying only together
// with another product, such as one operating system, is an ordinary match
// when a record for the same address states that operating system; one
// published for a single edition or build of the product, when the table
// says the service is that edition. Otherwise (condition.go):
//
//   - when the address's services state an operating system of another
//     family, the vulnerability is ruled out and counted in the record's
//     RuledOutTotal and in Summary.RuledOut. It is not a match. When it is
//     known to be exploited it is listed all the same, apart from the
//     matches, in Record.RuledOut, with its condition and with which port
//     stated the system that ruled it out: a record known to be exploited
//     is never absent from a report;
//   - when it is known to be exploited, it is listed with its condition
//     stated (output.Vulnerability.Condition): a match known to be
//     exploited is never left out;
//   - the rest are left out and counted in the record's Conditional and
//     in Summary.Conditional.
//
// With opts.Components, a vulnerability whose description names only the
// product's client programs or an optional module carries that scope,
// unless the record itself shows the module at work on the port (see
// featuresOf).
//
// The list is in reporting order (output.MoreUrgent): known-exploited
// first whatever the scope, then the unscoped, then the scoped. When more
// match than opts.Limit, the list keeps every match known to be exploited
// and then the highest scores (output.Shorten); the record's
// VulnerabilitiesMatched and VulnerabilitiesScoped count every match, and
// Summary.Omitted says how many were left out over the scan.
func Annotate(records []output.Record, table *cpe.Table, ix *Index, opts AnnotateOptions) Summary {
	var summary Summary
	if table == nil {
		return summary
	}
	stated := statedByAddress(records, table)
	uncovered := map[string]bool{}
	for i := range records {
		r := &records[i]
		subjects := subjectsOf(*r, table)
		r.CPE = identifiersOf(*r, subjects, table)
		if len(r.CPE) > 0 {
			summary.Identified++
		}
		if ix == nil || !anyVersion(subjects) {
			continue
		}
		summary.Checked++
		result := matchSubjects(ix, subjects, sourcesFor(stated[r.IP], r.Port), table, opts, namesSeveralProducts(*r))
		for _, id := range result.Uncovered {
			uncovered[id] = true
		}
		r.Vulnerabilities = result.Vulnerabilities
		r.VulnerabilitiesMatched = result.Total
		r.VulnerabilitiesScoped = result.Scoped
		r.Conditional = result.Conditional
		r.RuledOut = result.RuledOutListed
		r.RuledOutTotal = result.RuledOut
		r.RuledOutKnownExploited = result.RuledOutKnownExploited
		summary.tally(result)
	}
	summary.Uncovered = sortedKeys(uncovered)
	return summary
}

// tally adds one record's result to the summary.
func (s *Summary) tally(result Result) {
	s.Conditional += result.Conditional
	s.RuledOut += result.RuledOut
	s.RuledOutKnownExploited += result.RuledOutKnownExploited
	listed := result.Vulnerabilities
	if len(listed) == 0 {
		return
	}
	s.Matched++
	s.Vulnerabilities += len(listed)
	s.KnownExploited += output.CountKnownExploited(listed)
	s.Scoped += output.CountScoped(listed)
	s.Conditioned += output.CountConditioned(listed)
	if omitted := result.Total - len(listed); omitted > 0 {
		s.Truncated++
		s.Omitted += omitted
		s.OmittedScoped += result.Scoped - output.CountScoped(listed)
	}
}

// statedByAddress collects, for each address, the operating systems its
// records state and which port states each: the OS a fingerprint read and
// the distribution an SSH server names. A system several ports state is
// listed once for each.
func statedByAddress(records []output.Record, table *cpe.Table) map[string][]Source {
	out := map[string][]Source{}
	for _, r := range records {
		names := []string{r.OS}
		if r.SSH != nil {
			names = append(names, r.SSH.Distribution)
		}
		for _, name := range names {
			entry, ok := table.OS(name)
			if !ok {
				continue
			}
			for _, id := range entry.IDs {
				source := Source{Platform: id.String(), System: entry.Name, Port: r.Port}
				if !slices.Contains(out[r.IP], source) {
					out[r.IP] = append(out[r.IP], source)
				}
			}
		}
	}
	return out
}

// sourcesFor returns what an address's ports state, as the query for one of
// its ports takes it: ordered by port so that the answer never depends on
// the order the records came in, and with the statements of the port itself
// marked as its own.
func sourcesFor(stated []Source, port int) []Source {
	sources := slices.Clone(stated)
	slices.SortStableFunc(sources, func(a, b Source) int { return a.Port - b.Port })
	for i := range sources {
		sources[i].Own = sources[i].Port == port
	}
	return sources
}

// platformsOf lists the identifiers of the systems the sources state, once
// each, in the sources' order.
func platformsOf(sources []Source) []string {
	var platforms []string
	for _, source := range sources {
		platforms = AppendNew(platforms, []string{source.Platform})
	}
	return platforms
}

// sortedKeys returns a set's members in order.
func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// AnnotateHosts fills OSCPE on every host from the operating system names
// in its OS list, in the same order and without repeats.
func AnnotateHosts(hosts []output.Host, table *cpe.Table) {
	if table == nil {
		return
	}
	for i := range hosts {
		h := &hosts[i]
		var names []string
		for _, system := range h.OS {
			for _, name := range table.OSNames(system) {
				if !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
		h.OSCPE = names
	}
}
