package vuln

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file is about records that are published under a condition: only
// together with another product (most often one operating system), only for
// one edition or build of the product, or with no release named at all.
//
// A query either meets such a condition, rules it out, or leaves it open:
//
//   - met: the record is listed like any other;
//   - ruled out and the record is known to be exploited: the record is not
//     a match, and is listed apart with its condition and with what ruled
//     it out (Result.RuledOutListed). A record known to be exploited is
//     never absent from an answer, ruled out or not;
//   - ruled out otherwise: the record is not listed, and is counted
//     (Result.RuledOut);
//   - open and the record is known to be exploited: the record is listed
//     with its condition stated (output.Vulnerability.Condition);
//   - open otherwise: the record is left out and counted
//     (Result.Conditional).

// Words that close a stated condition, saying who did not meet it. They are
// Query.Unmet values.
const (
	// UnmetByScan closes a condition on a match made after a scan.
	UnmetByScan = "which this scan did not establish"
	// UnmetByLookup closes a condition on a match made by a lookup, where
	// the system and the edition are named on the command line.
	UnmetByLookup = "which was not named"
)

// Bounds on a stated condition, so that a record with a long list of
// systems or statements still gives one readable line.
const (
	// conditionNameLimit is how many products or edition words one
	// condition names before the rest are counted.
	conditionNameLimit = 4
	// conditionAlternativeLimit is how many different conditions of one
	// record are stated before the rest are summed up.
	conditionAlternativeLimit = 3
)

// The words of a stated condition.
const (
	// conditionStart opens a condition that was left open.
	conditionStart = "applies only "
	// conditionOr joins the different conditions of one record, any of
	// which would make it apply.
	conditionOr = "; or only "
	// conditionFurther stands for the conditions beyond
	// conditionAlternativeLimit.
	conditionFurther = "; or under another condition the record states"
	// conditionNoRelease is said of a record whose statements name the
	// product with no release, so that no version can be held against it.
	conditionNoRelease = "the record names no release of the product, so the version was not compared"
)

// The words that say who stated an operating system a ruling rests on. Each
// takes the systems' names; rulingPort takes the port first.
const (
	// rulingOwnPort is said of a system the query's own port states.
	rulingOwnPort = "the service on this port states %s"
	// rulingPort is said of a system another port of the address states.
	rulingPort = "port %d of this address states %s"
	// rulingNamed is said of a system named on the command line, which
	// only "vuln lookup -os" does.
	rulingNamed = "-os names %s"
	// rulingUnsourced is said of a system the query lists with nothing to
	// say who stated it.
	rulingUnsourced = "the query names %s"
	// rulingFiledAs names a system that its source states under one name
	// and the product identifier table files under another. It takes the
	// name as stated and then the table's, which stands in brackets, as
	// in "Win64 (Windows)".
	rulingFiledAs = "%s (%s)"
)

// Bounds on the evidence of a ruling.
const (
	// rulingSourceLimit is how many different speakers (ports) a ruling
	// names before the rest are counted, so that an address with many
	// ports still gives one readable line.
	rulingSourceLimit = 4
	// rulingFurther stands for the speakers beyond rulingSourceLimit; it
	// takes their number.
	rulingFurther = "%d more of its ports state further systems"
)

// Source says who stated one operating system a query lists in Platforms.
// It is what a ruling gives as its evidence.
type Source struct {
	// Platform is the system's identifier ("part:vendor:product"), as
	// Query.Platforms lists it.
	Platform string
	// System is the system's name as it was stated, for example "Debian".
	System string
	// Port is the port of the address whose service states the system.
	// Zero means no port did: the system was named on the command line.
	Port int
	// Own reports that Port is the port the query is about.
	Own bool
}

// known is what a query knows about where the product runs.
type known struct {
	// platforms holds the identifiers ("part:vendor:product") of what is
	// known to run beside the product, such as the operating system.
	platforms map[string]bool
	// order lists the same identifiers in the order the query gave them,
	// so that a ruling names its systems in an order that never depends
	// on chance.
	order []string
	// sources says who stated each platform; see Source.
	sources []Source
	// editions holds the edition and build words known to be true of the
	// product.
	editions map[string]bool
	// table names operating systems and gives their families. Nil names
	// nothing and rules nothing out.
	table *cpe.Table
}

// unmet is what one statement that covers the version still needs before
// the record applies.
type unmet struct {
	// with lists the products ("part:vendor:product") one of which must
	// run beside this one; nil when the statement needs none or one of
	// them is known to be present.
	with []string
	// only lists the edition and build words the statement is limited to
	// that are not known to be true of the product.
	only []string
	// noRelease reports that the statement names the product with no
	// release, so that the version could not be held against it.
	noRelease bool
}

// nothing reports whether the statement needs nothing more: it applies.
func (u unmet) nothing() bool {
	return len(u.with) == 0 && len(u.only) == 0 && !u.noRelease
}

// editionOnly reports whether nothing but an edition or build limit stands
// between the statement and the version.
func (u unmet) editionOnly() bool {
	return len(u.only) > 0 && len(u.with) == 0 && !u.noRelease
}

// unmetBy returns what the statement still needs, given what is known.
func (c Criterion) unmetBy(k known) unmet {
	need := unmet{noRelease: c.namesNoRelease()}
	if len(c.With) > 0 && !anyIn(c.With, k.platforms) {
		need.with = c.With
	}
	for _, limit := range c.Only {
		if !k.editions[limit] {
			need.only = append(need.only, limit)
		}
	}
	return need
}

// rulesOut reports whether what is known rules out a statement that needs
// one of these products beside this one. That takes all of the following:
//
//   - an operating system is known to be present, and the table knows its
//     family;
//   - every product the statement could be met by is an operating system
//     whose family the table knows;
//   - none of those families is the family of a system known to be present.
//
// So a host whose services state Debian rules out a record published for
// Windows only. It does not rule out one published for another Linux
// distribution: one distribution is often built from another and shares its
// faults, and a wrong ruling would hide a record. An edition or build is
// never ruled out, because the words records use for editions, target
// software and hardware do not exclude one another.
func (k known) rulesOut(with []string) bool {
	if len(with) == 0 || k.table == nil {
		return false
	}
	present := map[string]bool{}
	for id := range k.platforms {
		if family, ok := k.table.SystemFamily(id); ok {
			present[family] = true
		}
	}
	if len(present) == 0 {
		return false
	}
	for _, id := range with {
		family, ok := k.table.SystemFamily(id)
		if !ok || present[family] {
			return false
		}
	}
	return true
}

// conditionText states, in one line, the conditions of a record: open holds
// what each of its statements needs, and closing says who did not meet
// them (UnmetByScan or UnmetByLookup). An empty closing states the
// conditions alone, which is how a record that was ruled out reads:
// "applies only on Windows".
//
// When a statement with a release covers the version, only such statements
// are worded: "applies only on Alpine, which this scan did not establish".
// When every statement names no release, the line says so, after any other
// condition those statements carry.
func (k known) conditionText(open []unmet, closing string) string {
	worded := withRelease(open)
	noRelease := len(worded) == 0
	if noRelease {
		worded = open
	}
	var sentences []string
	if alternatives := k.alternatives(worded); len(alternatives) > 0 {
		sentence := conditionStart + alternatives
		if closing != "" {
			sentence += ", " + closing
		}
		sentences = append(sentences, sentence)
	}
	if noRelease {
		sentences = append(sentences, conditionNoRelease)
	}
	return strings.Join(sentences, "; ")
}

// matchKind returns how a record listed under an open condition was
// matched. When a statement that names a release covers the version, the
// version was compared and the match is one from the version
// (output.MatchVersion). When every open statement names no release, no
// version was held against any of them, and the match is one from the
// product alone (output.MatchProduct): the same test by which conditionText
// says that the version was not compared, so the two always agree.
func matchKind(open []unmet) string {
	if len(withRelease(open)) == 0 {
		return output.MatchProduct
	}
	return output.MatchVersion
}

// withRelease returns the open statements that name a release.
func withRelease(open []unmet) []unmet {
	var named []unmet
	for _, need := range open {
		if !need.noRelease {
			named = append(named, need)
		}
	}
	return named
}

// alternatives words the different conditions of the statements, each once
// and in the order met, joined as alternatives: "on Alpine; or only to the
// edition or build "enterprise"". It returns "" when no statement carries a
// condition to word.
func (k known) alternatives(open []unmet) string {
	var phrases []string
	for _, need := range open {
		phrase := k.phrase(need)
		if phrase != "" && !slices.Contains(phrases, phrase) {
			phrases = append(phrases, phrase)
		}
	}
	if len(phrases) > conditionAlternativeLimit {
		return strings.Join(phrases[:conditionAlternativeLimit], conditionOr) + conditionFurther
	}
	return strings.Join(phrases, conditionOr)
}

// phrase words what one statement needs: the products it needs one of, and
// the edition or build it is limited to.
func (k known) phrase(need unmet) string {
	var parts []string
	if len(need.with) > 0 {
		parts = append(parts, k.besidePhrase(need.with))
	}
	if len(need.only) > 0 {
		parts = append(parts, "to the edition or build "+oneOf(quoted(need.only)))
	}
	return strings.Join(parts, " and ")
}

// besidePhrase words the products a statement needs one of: "on Debian or
// Ubuntu" when they are all operating systems, and "together with ..." when
// any is not. A system the table names is called what a scan reports it as,
// which is also the name "vuln lookup -os" takes; anything else is given by
// its identifier.
func (k known) besidePhrase(with []string) string {
	names := make([]string, 0, len(with))
	allSystems := true
	for _, id := range with {
		names = append(names, k.nameOf(id))
		allSystems = allSystems && strings.HasPrefix(id, cpe.PartOS+":")
	}
	if allSystems {
		return "on " + oneOf(names)
	}
	return "together with " + oneOf(names)
}

// nameOf returns the name a scan reports a product under when the table has
// one, and its identifier otherwise.
func (k known) nameOf(id string) string {
	if k.table != nil {
		if name, ok := k.table.SystemName(id); ok {
			return name
		}
	}
	return id
}

// statement is what one source says for a ruling: who it is, and the
// systems it states, by name.
type statement struct {
	// source is who stated the systems; its Platform and System are not
	// used.
	source Source
	// systems are the names of the systems it states, once each.
	systems []string
}

// rulingEvidence states what a ruling rests on: every operating system known
// to be present whose family the table knows, each with who stated it. For
// example "port 22 of this address states Debian", or "the service on this
// port states Linux and port 22 of this address states Debian". A system is
// named as its source stated it, with the table's name for it added when
// that is another (statedName): "port 80 of this address states Win64
// (Windows)". A ruling
// compares a record's systems with all of these (see rulesOut), so all of
// them are named: the query's own port first, then the other ports by
// number, then what was named with no port.
func (k known) rulingEvidence() string {
	statements := k.rulingStatements()
	phrases := make([]string, 0, len(statements))
	for _, st := range statements {
		phrases = append(phrases, rulingPhrase(st.source, allOf(st.systems)))
	}
	if extra := len(phrases) - rulingSourceLimit; extra > 0 {
		phrases = append(phrases[:rulingSourceLimit], fmt.Sprintf(rulingFurther, extra))
	}
	return allOf(phrases)
}

// rulingStatements gathers, source by source, the systems a ruling rests
// on, in the order rulingEvidence names them.
func (k known) rulingStatements() []statement {
	var statements []statement
	for _, id := range k.order {
		if k.table == nil {
			break
		}
		if _, familyKnown := k.table.SystemFamily(id); !familyKnown {
			// A system of no known family rules nothing out.
			continue
		}
		source := k.sourceOf(id)
		at := slices.IndexFunc(statements, func(st statement) bool { return sameSpeaker(st.source, source) })
		if at < 0 {
			statements = append(statements, statement{source: source})
			at = len(statements) - 1
		}
		statements[at].systems = AppendNew(statements[at].systems, []string{k.statedName(source)})
	}
	slices.SortStableFunc(statements, func(a, b statement) int { return rulingRank(a.source) - rulingRank(b.source) })
	return statements
}

// statedName names a system in a ruling as its source stated it. A service
// may state its system under a name of its own: Apache httpd on Windows
// says "Win64". A condition names the same system as the table files it
// ("applies only on Windows"), so the table's name is added in brackets,
// "Win64 (Windows)", and a reader can hold the ruling against the condition
// without knowing the service's word. A system stated under the table's
// own name is named once. A ruling names each system one time, so the
// brackets stand at its only mention.
func (k known) statedName(source Source) string {
	filed := k.nameOf(source.Platform)
	if source.System == "" || strings.EqualFold(source.System, filed) {
		return source.System
	}
	return fmt.Sprintf(rulingFiledAs, source.System, filed)
}

// sameSpeaker reports whether two sources are one speaker: the same port,
// or both the command line.
func sameSpeaker(a, b Source) bool {
	return a.Port == b.Port && a.Own == b.Own
}

// sourceOf returns who stated a platform: the query's own port when it is
// among those that did, and otherwise the first source the query gives for
// it. A platform with no source is named as the table names it, with no
// speaker.
func (k known) sourceOf(id string) Source {
	found := Source{Platform: id, System: k.nameOf(id), Port: unsourcedPort}
	for _, source := range k.sources {
		switch {
		case source.Platform != id:
			continue
		case source.Own:
			return source
		case found.Port == unsourcedPort:
			found = source
		}
	}
	return found
}

// unsourcedPort marks, inside this file, a platform nothing says the source
// of. It is not a port a scan can report.
const unsourcedPort = -1

// rankAfterEveryPort is the rank of a system named with no port: above the
// highest port number there is.
const rankAfterEveryPort = 1 << 16

// rulingRank orders the speakers of a ruling: the query's own port, then
// the other ports by number, then a system named with no port, then one
// with no source at all.
func rulingRank(source Source) int {
	switch {
	case source.Own:
		return 0
	case source.Port > 0:
		return source.Port
	case source.Port == 0:
		return rankAfterEveryPort
	}
	return rankAfterEveryPort + 1
}

// rulingPhrase words one speaker and the systems it states.
func rulingPhrase(source Source, systems string) string {
	switch {
	case source.Own:
		return fmt.Sprintf(rulingOwnPort, systems)
	case source.Port > 0:
		return fmt.Sprintf(rulingPort, source.Port, systems)
	case source.Port == 0:
		return fmt.Sprintf(rulingNamed, systems)
	}
	return fmt.Sprintf(rulingUnsourced, systems)
}

// allOf joins names that all hold: "A", "A and B", "A, B and C".
func allOf(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

// quoted puts each word in double quotes.
func quoted(words []string) []string {
	out := make([]string, len(words))
	for i, word := range words {
		out[i] = `"` + word + `"`
	}
	return out
}

// oneOf joins names as a choice: "A", "A or B", "A, B or C". Beyond
// conditionNameLimit names the rest are counted: "A, B, C, D or 3 more".
func oneOf(names []string) string {
	if extra := len(names) - conditionNameLimit; extra > 0 {
		names = append(slices.Clone(names[:conditionNameLimit]), fmt.Sprintf("%d more", extra))
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " or " + names[last]
}
