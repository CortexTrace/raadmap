package vuln

import (
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// DefaultLimit is the most vulnerabilities returned for one product when a
// query sets no limit. A cut keeps every match known to be exploited, then
// the highest scores (output.Shorten), so a product with more known-exploited
// matches than the limit returns them all.
const DefaultLimit = output.DefaultVulnerabilityLimit

// NoLimit is the Query and AnnotateOptions limit that returns every match.
const NoLimit = -1

// Query asks which published vulnerabilities may apply to one release of a
// product.
type Query struct {
	// CPE is the product's CPE 2.3 name, for example
	// "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*". A shortened name that
	// stops after the product is accepted.
	CPE string
	// Also lists further CPE 2.3 names the same product is filed under.
	// Some products have more than one identifier in use; the answers
	// under every name are merged into one, each vulnerability once.
	Also []string
	// Version is the version as the service stated it, for example
	// "9.6p1". When it is empty, the version and update in each name are
	// used.
	Version string
	// Platforms lists the product identifiers ("part:vendor:product") of
	// what is known to run beside the product, such as the operating
	// system. A vulnerability published as applying only in combination
	// with another product is returned as an ordinary match only when
	// that product is listed; condition.go says what happens otherwise.
	Platforms []string
	// Sources says who stated each system in Platforms: which port of the
	// address, or the command line. A record that is ruled out gives it as
	// its evidence (output.RuledOut.RuledOutBy). A platform with no source
	// is said to be named by the query.
	Sources []Source
	// Editions lists the edition and build words known to be true of the
	// product, as vulnerability records spell them (for example
	// "enterprise"). A vulnerability published for one edition or build
	// only is returned as an ordinary match only when that word is listed.
	Editions []string
	// Table is the product identifier table. It names the operating
	// systems a stated condition mentions and gives their families, by
	// which a system in Platforms rules out a record published for a
	// system of another family. Nil names nothing and rules nothing out.
	Table *cpe.Table
	// Unmet is how a stated condition closes: UnmetByScan (also used when
	// it is empty) or UnmetByLookup.
	Unmet string
	// Limit is the most vulnerabilities to return. Zero means
	// DefaultLimit; NoLimit, or any negative number, means no limit.
	// Every match known to be exploited is returned whatever the limit.
	Limit int
	// Components is the table of each product's programs and modules.
	// With it, every match is given the scope its published description
	// supports (output.Vulnerability.Scope). Nil gives no scope.
	Components *components.Table
	// Features lists what was observed of the product where it runs, as
	// the components.Feature constants name it (for example that it
	// answered over TLS). A match that needs only a module the table says
	// such a feature shows is given no scope: the module was seen loaded.
	Features []string
}

// Result is the answer to a Query.
type Result struct {
	// Vulnerabilities are the matches in reporting order
	// (output.MoreUrgent), cut to the query's limit. The cut never removes
	// a match known to be exploited. Among them is every record known to
	// be exploited whose condition the query left open, with that
	// condition stated (output.Vulnerability.Condition).
	Vulnerabilities []output.Vulnerability
	// Total is how many matched before the limit was applied.
	Total int
	// Scoped is how many of Total carry a scope: their published
	// description places them in the product's client programs or in an
	// optional module, not in the service itself.
	Scoped int
	// KnownExploited is how many of Total are known to be exploited. All
	// of them are in Vulnerabilities.
	KnownExploited int
	// Conditional is how many more were left out because their condition
	// was left open: they are published as applying only together with
	// another product, or only to one edition or build, that the query
	// neither named nor ruled out, or they name no release. None of them
	// is known to be exploited: such a record is in Vulnerabilities.
	Conditional int
	// RuledOut is how many more were ruled out: they are published only
	// for an operating system of another family than the ones in the
	// query's Platforms. None of them is a match, and none is counted in
	// Total or KnownExploited. RuledOutKnownExploited is how many of them
	// are known to be exploited.
	RuledOut               int
	RuledOutKnownExploited int
	// RuledOutListed holds every record counted by RuledOutKnownExploited,
	// in reporting order, each with its condition and with what ruled it
	// out. A record known to be exploited is never absent from an answer;
	// no limit shortens this list. The records ruled out that are not
	// known to be exploited are counted in RuledOut and listed nowhere.
	RuledOutListed []output.RuledOut
	// Covered reports whether the index was built for the product, under
	// at least one of the query's names. When it is false, an empty answer
	// means "not looked up", not "none".
	Covered bool
	// Uncovered lists the product identifiers ("part:vendor:product")
	// among the query's names that the index was not built for.
	Uncovered []string
}

// Match returns the published vulnerabilities that may apply to a product
// and version, in reporting order: DefaultLimit of them, and every further
// one known to be exploited. cpeName is the product's CPE 2.3 name and
// version is the version as the service stated it. Every entry has
// Confirmed false and Match set to output.MatchVersion, but for a record
// known to be exploited that names no release, which is listed with Match
// set to output.MatchProduct (see matchKind). It returns nil when the name
// cannot be read, the version is unknown or nothing matches.
func (ix *Index) Match(cpeName, version string) []output.Vulnerability {
	result, err := ix.Lookup(Query{CPE: cpeName, Version: version})
	if err != nil {
		return nil
	}
	return result.Vulnerabilities
}

// Lookup answers a Query in full. It returns an error only when one of the
// query's CPE names cannot be read.
func (ix *Index) Lookup(q Query) (Result, error) {
	names, err := q.names()
	if err != nil {
		return Result{}, err
	}
	var result Result
	found := newOutcomes()
	facts := known{platforms: toSet(q.Platforms), order: q.Platforms, sources: q.Sources,
		editions: toSet(q.Editions), table: q.Table}
	for _, name := range names {
		productID := name.ID.String()
		if ix.Covers(productID) {
			result.Covered = true
		} else {
			result.Uncovered = append(result.Uncovered, productID)
		}
		version := strings.TrimSpace(q.Version)
		if version == "" {
			version = versionOf(name)
		}
		if version != "" {
			ix.test(productID, version, facts, found)
		}
	}
	parts := componentsOf(q.Components, names)
	for id := range found.matched {
		result.Vulnerabilities = append(result.Vulnerabilities, ix.scoped(id, parts, q.Features))
	}
	for id, open := range found.open {
		switch {
		case found.matched[id]:
			// A vulnerability that applies under one name is listed,
			// whatever another name's statements say.
		case ix.data.Records[id].Exploited:
			// Never left out: listed, with its condition stated.
			v := ix.scoped(id, parts, q.Features)
			v.Condition = facts.conditionText(open, q.unmetWords())
			v.Match = matchKind(open)
			result.Vulnerabilities = append(result.Vulnerabilities, v)
		default:
			result.Conditional++
		}
	}
	for id, ruled := range found.ruledOut {
		if found.matched[id] || len(found.open[id]) > 0 {
			continue
		}
		result.RuledOut++
		if ix.data.Records[id].Exploited {
			// Never absent: listed apart, with the condition and with
			// what ruled it out.
			result.RuledOutListed = append(result.RuledOutListed,
				ruledOutEntry(ix.scoped(id, parts, q.Features), facts.conditionText(ruled, ""), facts.rulingEvidence()))
		}
	}
	result.RuledOutListed = output.SortedRuledOut(result.RuledOutListed)
	result.RuledOutKnownExploited = len(result.RuledOutListed)
	result.Total = len(result.Vulnerabilities)
	result.Scoped = output.CountScoped(result.Vulnerabilities)
	result.KnownExploited = output.CountKnownExploited(result.Vulnerabilities)
	result.Vulnerabilities = cut(result.Vulnerabilities, q.Limit)
	return result, nil
}

// unmetWords returns how the query closes a stated condition.
func (q Query) unmetWords() string {
	if q.Unmet == "" {
		return UnmetByScan
	}
	return q.Unmet
}

// scoped builds the reported form of one record with the scope its
// published description supports, given the product's parts and what was
// observed of it.
func (ix *Index) scoped(id string, parts *components.Product, features []string) output.Vulnerability {
	v := ix.vulnerability(id)
	v.Scope = parts.Lift(parts.Scope(v.Summary), features)
	return v
}

// ruledOutEntry builds the reported form of a record known to be exploited
// that the query ruled out, from the record's figures, its condition and
// what ruled the condition out.
func ruledOutEntry(v output.Vulnerability, condition, evidence string) output.RuledOut {
	return output.RuledOut{ID: v.ID, Severity: v.Severity, Score: v.Score, KnownExploited: v.KnownExploited,
		Likelihood: v.Likelihood, Published: v.Published, Summary: v.Summary, Scope: v.Scope,
		Condition: condition, RuledOutBy: evidence}
}

// componentsOf returns the components row of the product a query is about:
// the row of the first of its names that has one, or nil.
func componentsOf(table *components.Table, names []cpe.Name) *components.Product {
	for _, name := range names {
		if product, ok := table.Product(name.ID); ok {
			return product
		}
	}
	return nil
}

// outcomes gathers what a lookup finds across a product's names.
type outcomes struct {
	// matched holds the identifiers of the vulnerabilities that apply.
	matched map[string]bool
	// open holds, for each vulnerability that would apply only under a
	// condition the query neither met nor ruled out, what each of its
	// statements still needs.
	open map[string][]unmet
	// ruledOut holds, for each vulnerability whose statements cover the
	// version only under a condition the query rules out, what each of
	// those statements needs.
	ruledOut map[string][]unmet
}

// newOutcomes returns an empty set of outcomes.
func newOutcomes() outcomes {
	return outcomes{matched: map[string]bool{}, open: map[string][]unmet{}, ruledOut: map[string][]unmet{}}
}

// test holds one version against every vulnerability filed under one
// product identifier and records the outcome of each.
func (ix *Index) test(productID, version string, facts known, found outcomes) {
	parsed, ok := ParseVersion(version)
	for _, app := range ix.data.Products[productID] {
		verdict := applies(app.Criteria, version, parsed, ok, facts)
		switch verdict.outcome {
		case appliesYes:
			found.matched[app.ID] = true
		case appliesConditionally:
			found.open[app.ID] = append(found.open[app.ID], verdict.open...)
		case appliesRuledOut:
			found.ruledOut[app.ID] = append(found.ruledOut[app.ID], verdict.ruled...)
		}
	}
}

// names parses the query's CPE names: CPE first, then Also, without
// repeats of the same product.
func (q Query) names() ([]cpe.Name, error) {
	var names []cpe.Name
	seen := map[cpe.ID]bool{}
	for _, text := range append([]string{q.CPE}, q.Also...) {
		name, err := cpe.Parse(text)
		if err != nil {
			return nil, err
		}
		if !seen[name.ID] {
			seen[name.ID] = true
			names = append(names, name)
		}
	}
	return names, nil
}

// versionOf rebuilds the stated version from a name's version and update
// components, or returns "" when the name gives no version.
func versionOf(name cpe.Name) string {
	if isAny(name.Version) || name.Version == cpe.NotApplicable {
		return ""
	}
	version := unquote(name.Version)
	if !isAny(name.Update) && name.Update != cpe.NotApplicable {
		version += unquote(name.Update)
	}
	return version
}

// Outcomes of testing one vulnerability's statements against a version.
const (
	// appliesNo: no statement covers the version.
	appliesNo = iota
	// appliesYes: a statement covers the version, on its own or together
	// with a product the query listed.
	appliesYes
	// appliesConditionally: the statements that cover the version need
	// another product, or are limited to an edition or build, that the
	// query neither listed nor ruled out; or they name no release.
	appliesConditionally
	// appliesRuledOut: every statement that covers the version needs an
	// operating system of another family than the ones the query listed.
	appliesRuledOut
)

// verdict is the outcome of testing one vulnerability's statements.
type verdict struct {
	// outcome is one of the applies constants.
	outcome int
	// open holds, for appliesConditionally, what each statement that was
	// left open still needs.
	open []unmet
	// ruled holds, for appliesRuledOut, what each statement that was ruled
	// out needs.
	ruled []unmet
}

// editionsThatCoverAll is how many differently limited statements must
// cover a version before the vulnerability is taken to apply whichever
// edition the service is; see applies.
const editionsThatCoverAll = 2

// applies tests one vulnerability's statements against a version, given
// what is known about where the product runs.
//
// A statement limited to an edition or build applies when that limit is
// among the known editions. When no edition is known at all, one more case
// applies: a record that covers the version under two or more different
// limits (for example once for the community edition and once for the
// enterprise edition) is about every edition, not one, so it applies
// whichever the service is.
//
// A statement that names no release is never met by a version. It is left
// open like any other unmet condition, unless what is known rules it out.
func applies(criteria []Criterion, raw string, parsed Version, ok bool, facts known) verdict {
	var open, ruled []unmet
	limitsSeen := map[string]bool{}
	for _, c := range criteria {
		if !c.namesNoRelease() && !c.Matches(raw, parsed, ok) {
			continue
		}
		need := c.unmetBy(facts)
		switch {
		case need.nothing():
			return verdict{outcome: appliesYes}
		case facts.rulesOut(need.with):
			ruled = append(ruled, need)
			continue
		}
		open = append(open, need)
		if need.editionOnly() {
			limitsSeen[strings.Join(c.Only, ",")] = true
		}
	}
	switch {
	case len(facts.editions) == 0 && len(limitsSeen) >= editionsThatCoverAll:
		return verdict{outcome: appliesYes}
	case len(open) > 0:
		return verdict{outcome: appliesConditionally, open: open}
	case len(ruled) > 0:
		return verdict{outcome: appliesRuledOut, ruled: ruled}
	}
	return verdict{outcome: appliesNo}
}

// toSet turns a list into a set.
func toSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		set[item] = true
	}
	return set
}

// anyIn reports whether any item is in the set.
func anyIn(items []string, set map[string]bool) bool {
	for _, item := range items {
		if set[item] {
			return true
		}
	}
	return false
}

// vulnerability builds the reported form of one record.
func (ix *Index) vulnerability(id string) output.Vulnerability {
	r := ix.data.Records[id]
	return output.Vulnerability{
		ID:             id,
		Severity:       r.Severity,
		Score:          r.Score,
		KnownExploited: r.Exploited,
		Likelihood:     r.Likelihood,
		Match:          output.MatchVersion,
		Confirmed:      false,
		Published:      r.Published,
		Summary:        r.Summary,
	}
}

// cut applies a limit to a list: zero means DefaultLimit and a negative
// number means no limit. It keeps every match known to be exploited, then
// the highest scores, and returns what is kept in reporting order
// (output.Shorten), so the list can be longer than the limit.
func cut(list []output.Vulnerability, limit int) []output.Vulnerability {
	if limit == 0 {
		limit = DefaultLimit
	}
	return output.Shorten(list, limit)
}

// AppendNew appends the items of more that list does not hold yet.
func AppendNew(list, more []string) []string {
	for _, item := range more {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}
