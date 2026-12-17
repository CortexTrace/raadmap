package output

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes the vulnerabilities under a port in the text report. A
// vulnerability here is a lead: unless a test confirmed it, it was matched
// from the product and version alone, and the report says so on every line.

// Words of the vulnerability lines.
const (
	// exploitedMark flags a vulnerability in the public catalogue of
	// vulnerabilities known to be exploited.
	exploitedMark = "KNOWN EXPLOITED"
	// unknownValue stands in a column for a value that was not published.
	unknownValue = "-"
	// percent turns a probability into a percentage.
	percent = 100
	// versionMatchNote explains how far a match from the version can be
	// trusted.
	versionMatchNote = "A version match is a lead to check, not a finding: a distribution may have " +
		"fixed the fault without changing the version number."
	// vulnerabilityIDLimit bounds a printed identifier.
	vulnerabilityIDLimit = 40
)

// How an entry's line words a match no test confirmed.
const (
	// versionMatchWords is said of a match made from the product and
	// version (MatchVersion).
	versionMatchWords = "version match, not confirmed"
	// productMatchWords is said of a match made from the product alone,
	// whose record names no release (MatchProduct). It does not say "not
	// confirmed" of a version, because no version was compared.
	productMatchWords = "product match, version not compared"
)

// conditionLabel opens the line that states a condition a listed match is
// published under and the scan left open (Vulnerability.Condition).
const conditionLabel = "Condition: "

// vulnerabilities writes the vulnerabilities that may apply to a port's
// products in reporting order (see MoreUrgent): for each its identifier,
// severity, score, a mark when it is known to be exploited, the likelihood of
// exploitation, and whether the match was confirmed; then, on a line of its
// own, a condition the record is published under that the scan left open;
// then its publication date and summary. Those known to be exploited come
// first whatever their scope and are all listed, even past the limit on a
// long list. The other entries whose description places the fault outside
// the service (a scope) come after the unscoped ones, each kind under a line
// that says what it means. The heading counts every match, and a list that
// leaves any out says how many and of which kind.
//
// Directly under the matches, and under the line that says what a shortened
// list left out, come the records known to be exploited that the scan ruled
// out (see ruledOut). They are counted apart in the heading and are written
// even when nothing matched. The line that says how far a version match can
// be trusted closes the section, after both lists, so that nothing stands
// between a port's matches and the records ruled out for it.
func (t *textReport) vulnerabilities(rec Record) {
	if len(rec.Vulnerabilities) == 0 && len(rec.RuledOut) == 0 {
		return
	}
	shown := Shorten(rec.Vulnerabilities, t.opts.vulnerabilityLimit())
	matched, scoped := rec.vulnerabilityTotals()
	t.paragraphIn(portIndent, colour.Label, fmt.Sprintf("Vulnerabilities (%s)",
		withRuledOut(applyCount(matched, scoped, "this service"), rec.ruledOutCount())))
	idWidth, severityWidth := vulnerabilityWidths(shown)
	section := ScopeKindService
	for _, v := range shown {
		if next := ListSection(v); next != section {
			section = next
			t.scopeHeading(ScopeHeading(section))
		}
		t.row(sectionIndent, vulnerabilityLine(v, idWidth, severityWidth)...)
		if v.Condition != "" {
			t.condition(bounded(v.Condition, textFieldLimit*2))
		}
		t.about(v)
	}
	if note := leftOutNote(matched, scoped, len(rec.Vulnerabilities), shown); note != "" {
		t.paragraph(sectionIndent, note)
	}
	t.ruledOut(rec.RuledOut)
	if anyVersionMatch(rec.Vulnerabilities) {
		t.paragraph(sectionIndent, versionMatchNote)
	}
}

// about writes the line under an entry that gives its publication date and
// summary, when it has either.
func (t *textReport) about(v Vulnerability) {
	if about := joinNonEmpty(" ", publishedText(v.Published), bounded(v.Summary, textFieldLimit*2)); about != "" {
		t.paragraph(quoteIndent, about)
	}
}

// ruledOut writes, directly under a port's matches, the records known to be
// exploited whose condition the scan ruled out: a line that says what the
// list is, then each entry with its figures, its condition and what ruled it
// out, and its publication date and summary. Every entry is written; no limit
// shortens this list. An entry is not a match, so its line carries no words
// about a match.
func (t *textReport) ruledOut(list []RuledOut) {
	if len(list) == 0 {
		return
	}
	sorted := SortedRuledOut(list)
	entries := make([]Vulnerability, len(sorted))
	for i, r := range sorted {
		entries[i] = r.Figures()
	}
	t.scopeHeading(RuledOutHeading)
	idWidth, severityWidth := vulnerabilityWidths(entries)
	for i, r := range sorted {
		t.row(sectionIndent, ruledOutLine(entries[i], idWidth, severityWidth)...)
		t.condition(bounded(r.ConditionLine(), textFieldLimit*2))
		t.about(entries[i])
	}
}

// condition writes the line that states the condition of an entry, its
// label painted as one. text is sanitised already.
func (t *textReport) condition(text string) {
	t.opened(quoteIndent, colour.Label, strings.TrimRight(conditionLabel, " "), conditionLabel+text+".")
}

// scopeHeading writes the sentence that heads a group of entries: those of
// one scope, or those ruled out. It opens with the name of the group and a
// colon, and the name is painted as a label.
func (t *textReport) scopeHeading(heading string) {
	name, _, _ := strings.Cut(heading, ":")
	t.opened(sectionIndent, colour.Label, name+":", heading)
}

// withRuledOut adds to a count of matches, after a semicolon, how many
// records known to be exploited were ruled out, when there are any: "51 may
// apply; 1 ruled out, known to be exploited". Those records are in neither
// number before the semicolon.
func withRuledOut(count string, ruledOut int) string {
	if ruledOut == 0 {
		return count
	}
	return fmt.Sprintf("%s; %d %s", count, ruledOut, ruledOutCountWords)
}

// vulnerabilityTotals returns how many vulnerabilities matched a port in all
// and how many of those carry a scope. A record that does not say, because
// it was not filled by the matcher, counts what it lists.
func (r Record) vulnerabilityTotals() (matched, scoped int) {
	matched = max(r.VulnerabilitiesMatched, len(r.Vulnerabilities))
	scoped = max(r.VulnerabilitiesScoped, CountScoped(r.Vulnerabilities))
	return matched, min(scoped, matched)
}

// Where a reader finds the matches a list left out.
const (
	// elsewhereAll says the other formats hold every match.
	elsewhereAll = "The JSON lines, XML and HTML reports list every one."
	// elsewhereSome says the other formats were cut too, and names the
	// scan option that lifts their limit.
	elsewhereSome = "The JSON lines, XML and HTML reports list %d of the %d; " +
		`scan with "--vuln-limit 0" for every one.`
)

// leftOutNote is the line under a list that does not show every match: how
// many were left out, how many of those are scoped, that none of them is
// known to be exploited, and where to read them. matched and scoped count
// every match of the port, recorded is how many of them the record holds and
// shown is the list as printed. It returns "" when nothing was left out.
func leftOutNote(matched, scoped, recorded int, shown []Vulnerability) string {
	left := matched - len(shown)
	if left <= 0 {
		return ""
	}
	note := fmt.Sprintf("and %d more", left)
	if leftScoped := scoped - CountScoped(shown); leftScoped > 0 {
		note += fmt.Sprintf(", %d of them client-side or needing a module", leftScoped)
	}
	note += "; none of them is known to be exploited. "
	if recorded < matched {
		return note + fmt.Sprintf(elsewhereSome, recorded, matched)
	}
	return note + elsewhereAll
}

// applyCount words a count of every vulnerability that matched. With none
// scoped it is "3 may apply". Otherwise it gives the number matched and its
// split: how many may apply to the service and how many are placed, by their
// own description, in client programs or in an optional module; where names
// what they may apply to.
func applyCount(matched, scoped int, where string) string {
	if scoped == 0 {
		return fmt.Sprintf("%d may apply", matched)
	}
	return fmt.Sprintf("%d matched: %d may apply to %s; %d client-side or needing a module", matched, matched-scoped, where, scoped)
}

// vulnerabilityWidths returns the widths of the identifier and severity
// columns for the listed vulnerabilities.
func vulnerabilityWidths(list []Vulnerability) (idWidth, severityWidth int) {
	for _, v := range list {
		idWidth = max(idWidth, utf8.RuneCountInString(bounded(v.ID, vulnerabilityIDLimit)))
		severityWidth = max(severityWidth, utf8.RuneCountInString(severityText(v)))
	}
	return idWidth, severityWidth
}

// vulnerabilityLine is the one-line statement of a vulnerability, in
// pieces (see entryLine).
func vulnerabilityLine(v Vulnerability, idWidth, severityWidth int) []part {
	return entryLine(v, idWidth, severityWidth, matchText(v))
}

// ruledOutLine is the one-line statement of a record that was ruled out.
// It has the columns of a vulnerability's line without the one that says
// how the match was made: the record is not a match.
func ruledOutLine(v Vulnerability, idWidth, severityWidth int) []part {
	return entryLine(v, idWidth, severityWidth, "")
}

// entryLine sets out the columns of one entry: its identifier, severity and
// score, a mark when it is known to be exploited, the likelihood of
// exploitation, how it was matched (empty for an entry that is not a
// match), its scope and the product it is for.
//
// The line is returned in pieces, for the writer to paint: the identifier
// and the severity in the colour of the severity band, the mark of a
// vulnerability known to be exploited in its own, and the rest plain.
// Joined, the pieces are the line as it is printed with colour off.
func entryLine(v Vulnerability, idWidth, severityWidth int, match string) []part {
	id, severity := bounded(v.ID, vulnerabilityIDLimit), severityText(v)
	band := colour.Severity(v.Severity)
	pieces := []part{
		styled(band, id), plain(strings.TrimPrefix(padRight(id, idWidth+len(columnGap)), id)),
		styled(band, severity), plain(strings.TrimPrefix(padRight(severity, severityWidth+len(columnGap)), severity)),
		plain(scoreText(v.Score)),
	}
	if v.KnownExploited {
		pieces = append(pieces, plain(columnGap), styled(colour.Exploited, exploitedMark))
	}
	if rest := joinNonEmpty(columnGap, likelihoodText(v.Likelihood), match, scopeText(v.Scope), productText(v.Product)); rest != "" {
		pieces = append(pieces, plain(columnGap+rest))
	}
	return pieces
}

// scopeText names, on a vulnerability's line, where its description places
// the fault: the modules of a module scope, that it is client-side, or the
// scope itself when it is one this version does not know. The words are on
// the line as well as above the group, because an entry known to be exploited
// is listed at the head of the list, away from its group.
func scopeText(scope string) string {
	switch ScopeKind(scope) {
	case ScopeKindModule:
		return ScopeModuleWord + bounded(strings.Join(ScopeModules(scope), ", "), textFieldLimit)
	case ScopeKindClient:
		return ScopeClientWord
	case ScopeKindOther:
		return ScopeOtherWord + bounded(scope, textShortLimit)
	}
	return ""
}

// productText names, on a vulnerability's line, the product it is for. It is
// set when the port names more than one product, for example an application
// and the server in front of it.
func productText(product string) string {
	if product == "" {
		return ""
	}
	return "for " + bounded(product, textShortLimit)
}

// severityText is the published severity band, or a dash when there is none.
func severityText(v Vulnerability) string {
	if v.Severity == "" {
		return unknownValue
	}
	return bounded(v.Severity, textShortLimit)
}

// scoreText is the published base score with one decimal, or a dash when none
// was published.
func scoreText(score float64) string {
	if score <= 0 {
		return unknownValue
	}
	return fmt.Sprintf("%.1f", score)
}

// likelihoodText is the published probability of exploitation in the next 30
// days as a percentage, or nothing when none was published.
func likelihoodText(likelihood float64) string {
	if likelihood <= 0 {
		return ""
	}
	return fmt.Sprintf("likelihood %.1f%%", likelihood*percent)
}

// matchText says how the vulnerability was matched and whether a test
// confirmed it. A match from the product alone says that the version was
// not compared, so that it is never read as a version match.
func matchText(v Vulnerability) string {
	switch {
	case v.Confirmed:
		return "confirmed by a test"
	case v.Match == MatchVersion:
		return versionMatchWords
	case v.Match == MatchProduct:
		return productMatchWords
	case v.Match != "":
		return bounded(v.Match, textShortLimit) + " match, not confirmed"
	default:
		return "not confirmed"
	}
}

// publishedText introduces a vulnerability's summary with its publication
// date.
func publishedText(date string) string {
	if date == "" {
		return ""
	}
	return "Published " + bounded(date, textShortLimit) + "."
}

// anyVersionMatch reports whether any listed vulnerability is an unconfirmed
// match from the version, which the closing note explains.
func anyVersionMatch(list []Vulnerability) bool {
	for _, v := range list {
		if !v.Confirmed && v.Match == MatchVersion {
			return true
		}
	}
	return false
}
