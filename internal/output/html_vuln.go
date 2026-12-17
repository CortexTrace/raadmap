package output

import (
	"fmt"
	"regexp"
	"strings"
)

// This file builds what the HTML report shows of a port's vulnerabilities:
// the matches in reporting order, the records ruled out, the counts by
// severity for the head of the page, and the link from an identifier to its
// public record.

// The severity bands, as the published records name them. Each is also the
// name of the class that colours it.
const (
	severityCritical = "critical"
	severityHigh     = "high"
	severityMedium   = "medium"
	severityLow      = "low"
	// severityUnrated stands for a record with no band, or with a band
	// RaadMap does not know.
	severityUnrated = "unrated"
)

// severityOrder lists the bands from the most severe to the least.
var severityOrder = []string{severityCritical, severityHigh, severityMedium, severityLow, severityUnrated}

// htmlVulnerabilities is everything the page shows of one port's
// vulnerabilities.
type htmlVulnerabilities struct {
	// Count says how many matched, in the words of the readable report.
	Count string
	// Groups are the listed matches in reporting order: those known to be
	// exploited and those that may apply to the service first, then each
	// kind of scope under the line that explains it.
	Groups []htmlVulnerabilityGroup
	// LeftOut says how many matches the list does not show, or is "".
	LeftOut string
	// RuledOutHeading and RuledOut are the records known to be exploited
	// that the scan ruled out, under the line that says what they are.
	RuledOutHeading string
	RuledOut        []htmlVulnerability
	// MatchNote says how far a match from the version can be trusted.
	MatchNote string
}

// htmlVulnerabilityGroup is one part of a list of matches.
type htmlVulnerabilityGroup struct {
	// Heading explains the group, or is "" for the first.
	Heading string
	// Entries are its matches.
	Entries []htmlVulnerability
}

// htmlVulnerability is one published vulnerability as the page shows it.
type htmlVulnerability struct {
	// ID is the public identifier, and Link the address of its public
	// record, or "" when the identifier is not of a form RaadMap links.
	ID, Link string
	// Severity is the band as published and SeverityClass the class that
	// colours it, one of the severity constants.
	Severity, SeverityClass string
	// Score is the published base score, or a dash.
	Score string
	// KnownExploited reports that the record is in the public catalogue of
	// vulnerabilities known to be exploited.
	KnownExploited bool
	// Likelihood is the published probability of exploitation, or "".
	Likelihood string
	// Match says how the match was made; it is "" for a record ruled out.
	Match string
	// Scope and Product say which part of which product the record names.
	Scope, Product string
	// Condition is the condition the record is published under, with what
	// ruled it out for a record that was.
	Condition string
	// Published and Summary are the date and the first sentence of the
	// published description.
	Published, Summary string
}

// newHTMLVulnerabilities builds the view of a port's vulnerabilities, or
// returns nil for a port with none and nothing ruled out. Every match the
// record holds is listed, in reporting order (MoreUrgent).
func newHTMLVulnerabilities(rec Record) *htmlVulnerabilities {
	if len(rec.Vulnerabilities) == 0 && len(rec.RuledOut) == 0 {
		return nil
	}
	shown := Sorted(rec.Vulnerabilities)
	matched, scoped := rec.vulnerabilityTotals()
	view := &htmlVulnerabilities{
		Count:   withRuledOut(applyCount(matched, scoped, "this service"), rec.ruledOutCount()),
		Groups:  vulnerabilityGroups(shown),
		LeftOut: htmlLeftOutNote(matched, scoped, shown),
	}
	for _, ruled := range SortedRuledOut(rec.RuledOut) {
		entry := newHTMLVulnerability(ruled.Figures())
		entry.Match = ""
		entry.Condition = clean(ruled.ConditionLine())
		view.RuledOut = append(view.RuledOut, entry)
	}
	if len(view.RuledOut) > 0 {
		view.RuledOutHeading = RuledOutHeading
	}
	if anyVersionMatch(rec.Vulnerabilities) {
		view.MatchNote = versionMatchNote
	}
	return view
}

// htmlLeftOutNote is the line under a port's list of matches when the scan's
// limit (--vuln-limit) kept some out of the record: a whole sentence that
// says how many, how many of those are client-side or need a module, that
// none of them is known to be exploited, and how to list every one. Unlike
// the readable report's note it points to no other file, because the page
// lists every match the scan recorded. It returns "" when nothing was left
// out.
func htmlLeftOutNote(matched, scoped int, shown []Vulnerability) string {
	left := matched - len(shown)
	if left <= 0 {
		return ""
	}
	note := fmt.Sprintf("The scan's limit left %d more %s out of this list", left,
		plural(left, "match", "matches"))
	switch leftScoped := scoped - CountScoped(shown); {
	case leftScoped > 0 && left == 1:
		note += ", one client-side or needing a module"
	case leftScoped > 0:
		note += fmt.Sprintf(", %d of them client-side or needing a module", leftScoped)
	}
	exploited := "none of them is known to be exploited"
	if left == 1 {
		exploited = "it is not known to be exploited"
	}
	return note + "; " + exploited + `. Scan with "--vuln-limit 0" to list every one.`
}

// vulnerabilityGroups splits a sorted list where its section changes (see
// ListSection), so each kind of scope sits under the line that explains it.
func vulnerabilityGroups(sorted []Vulnerability) []htmlVulnerabilityGroup {
	var groups []htmlVulnerabilityGroup
	section := ScopeKindService
	for i, v := range sorted {
		next := ListSection(v)
		if i == 0 || next != section {
			heading := ""
			if next != ScopeKindService {
				heading = ScopeHeading(next)
			}
			groups = append(groups, htmlVulnerabilityGroup{Heading: heading})
			section = next
		}
		last := &groups[len(groups)-1]
		last.Entries = append(last.Entries, newHTMLVulnerability(v))
	}
	return groups
}

// newHTMLVulnerability builds the view of one match.
func newHTMLVulnerability(v Vulnerability) htmlVulnerability {
	return htmlVulnerability{
		ID:             clean(v.ID),
		Link:           recordPage(v.ID),
		Severity:       severityText(v),
		SeverityClass:  severityClass(v.Severity),
		Score:          scoreText(v.Score),
		KnownExploited: v.KnownExploited,
		Likelihood:     likelihoodText(v.Likelihood),
		Match:          matchText(v),
		Scope:          scopeText(v.Scope),
		Product:        productText(v.Product),
		Condition:      clean(v.Condition),
		Published:      clean(v.Published),
		Summary:        clean(v.Summary),
	}
}

// severityClass returns the band a published severity names, whatever its
// capitals, or severityUnrated for any other text. The class of an entry is
// therefore always one of five words of RaadMap's own.
func severityClass(severity string) string {
	band := strings.ToLower(strings.TrimSpace(severity))
	for _, known := range severityOrder {
		if band == known {
			return band
		}
	}
	return severityUnrated
}

// Linking an identifier to its public record.
const (
	// cveRecordPage is the page of one record of the CVE programme; the
	// identifier follows it.
	cveRecordPage = "https://www.cve.org/CVERecord?id="
)

// cveIdentifier matches a CVE identifier as the CVE programme writes one:
// the prefix, a year of four digits and a sequence number of four digits or
// more. Nothing else is ever made into a link.
var cveIdentifier = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// recordPage returns the address of the public record of a vulnerability,
// or "" when its identifier is not a CVE identifier. It is the one place
// the page makes a link out of anything a scan or an index supplied, and
// what it lets through is letters, digits and hyphens in a fixed form.
func recordPage(id string) string {
	if !cveIdentifier.MatchString(id) {
		return ""
	}
	return cveRecordPage + id
}

// htmlSeverityCount is how many listed vulnerabilities carry one severity.
type htmlSeverityCount struct {
	// Class is the band, one of the severity constants, and Label the word
	// shown for it.
	Class, Label string
	// Count is how many listed vulnerabilities are in the band.
	Count int
	// Exploited is how many of those are known to be exploited.
	Exploited int
}

// severityCounts counts the vulnerabilities the page lists by severity,
// most severe first. The four published bands are present even at zero,
// so the scale reads the same on every report; the count of records with no
// band is given only when there is one. It returns no counts when nothing
// is listed. note says how many matches the lists leave out, when the limit
// for one port cut any: those are in the total of matches and in no band.
func severityCounts(records []Record) (counts []htmlSeverityCount, note string) {
	byClass := map[string]*htmlSeverityCount{}
	listed, matched := 0, 0
	for _, rec := range records {
		total, _ := rec.vulnerabilityTotals()
		matched += total
		for _, v := range rec.Vulnerabilities {
			listed++
			class := severityClass(v.Severity)
			if byClass[class] == nil {
				byClass[class] = &htmlSeverityCount{}
			}
			byClass[class].Count++
			if v.KnownExploited {
				byClass[class].Exploited++
			}
		}
	}
	if listed == 0 {
		return nil, ""
	}
	for _, class := range severityOrder {
		count := htmlSeverityCount{Class: class, Label: class}
		if found := byClass[class]; found != nil {
			count.Count, count.Exploited = found.Count, found.Exploited
		}
		if class == severityUnrated && count.Count == 0 {
			continue
		}
		counts = append(counts, count)
	}
	if left := matched - listed; left > 0 {
		note = fmt.Sprintf("%d more matched and %s not listed: the limit for one port left %s out. None of them is known to be exploited.",
			left, plural(left, "is", "are"), plural(left, "it", "them"))
	}
	return counts, note
}
