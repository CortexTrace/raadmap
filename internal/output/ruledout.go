package output

import "sort"

// This file is about the records a scan ruled out although they are known to
// be exploited. A record known to be exploited is never absent from a
// report. When the scan ruled its condition out (it is published for one
// operating system only, and the address's services state a system of
// another family), it is not a match, so it is not in Record.Vulnerabilities
// and no count of matches holds it. It is listed apart, in Record.RuledOut,
// with the condition and with what ruled it out, so that a reader can check
// the ruling: one address can stand in front of more than one machine.

// RuledOut is one published vulnerability known to be exploited whose record
// is published under a condition the scan ruled out. It is not a match and
// is counted with none.
type RuledOut struct {
	// ID is the public identifier, for example "CVE-2017-12615".
	ID string `json:"id"`
	// Severity is the published band: "critical", "high", "medium" or "low".
	Severity string `json:"severity,omitempty"`
	// Score is the published base score, 0 to 10.
	Score float64 `json:"score,omitempty"`
	// KnownExploited is true on every entry: only a record in the public
	// catalogue of vulnerabilities known to be exploited is listed once it
	// is ruled out. It is written so that the entry says why it is there.
	KnownExploited bool `json:"known_exploited"`
	// Likelihood is the published probability of exploitation in the next 30
	// days, 0 to 1.
	Likelihood float64 `json:"likelihood,omitempty"`
	// Published is the date the vulnerability was published, YYYY-MM-DD.
	Published string `json:"published,omitempty"`
	// Summary is the first sentence of the published description, bounded.
	Summary string `json:"summary,omitempty"`
	// Product names the product the record is published for, on a port that
	// names more than one; see Vulnerability.Product.
	Product string `json:"product,omitempty"`
	// Scope says which part of the product the published description names,
	// when that is not the service itself; see Vulnerability.Scope.
	Scope string `json:"scope,omitempty"`
	// Condition states, in RaadMap's own words, the condition the record
	// is published under: for example "applies only on Windows".
	Condition string `json:"condition"`
	// RuledOutBy states what ruled the condition out and who stated it: for
	// example "port 22 of this address states Debian".
	RuledOutBy string `json:"ruled_out_by"`
}

// Words the readable reports use for the records ruled out.
const (
	// RuledOutHeading is the line above the entries ruled out, in the scan's
	// readable report and in the lookup command.
	RuledOutHeading = "Ruled out: each entry below is known to be exploited, and its record is published under a condition " +
		"that was ruled out. It is not counted among the matches. Its Condition line says what ruled it out, " +
		"so that the ruling can be checked."
	// RuledOutBecause joins an entry's condition to what ruled it out, on
	// its Condition line: "applies only on Windows; ruled out because port
	// 22 of this address states Debian".
	RuledOutBecause = "; ruled out because "
	// ruledOutCountWords follow the number of entries ruled out wherever a
	// count of them is printed.
	ruledOutCountWords = "ruled out, known to be exploited"
)

// Figures returns the figures of an entry ruled out in the form the order of
// a list and the columns of a line are worked out from. The entry is not a
// match: Match stays empty, and no count of matches may be fed from it.
func (r RuledOut) Figures() Vulnerability {
	return Vulnerability{ID: r.ID, Severity: r.Severity, Score: r.Score, KnownExploited: r.KnownExploited,
		Likelihood: r.Likelihood, Published: r.Published, Summary: r.Summary, Product: r.Product, Scope: r.Scope}
}

// ConditionLine is what an entry ruled out prints after its Condition label:
// the condition, then what ruled it out.
func (r RuledOut) ConditionLine() string {
	if r.RuledOutBy == "" {
		return r.Condition
	}
	return r.Condition + RuledOutBecause + r.RuledOutBy
}

// SortedRuledOut returns a copy of a list of entries ruled out in reporting
// order: the highest score first, then as MoreUrgent decides. Every format
// that writes the list calls it.
func SortedRuledOut(list []RuledOut) []RuledOut {
	sorted := append([]RuledOut(nil), list...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return MoreUrgent(sorted[i].Figures(), sorted[j].Figures())
	})
	return sorted
}

// ruledOutCount returns how many records known to be exploited the scan
// ruled out for a port. A record that does not say, because it was not
// filled by the matcher, counts what it lists.
func (r Record) ruledOutCount() int {
	return max(r.RuledOutKnownExploited, len(r.RuledOut))
}

// ruledOutTotal returns how many records the scan ruled out for a port in
// all, known to be exploited or not. It is never smaller than the number
// known to be exploited, so a record that was not filled by the matcher
// counts what it lists.
func (r Record) ruledOutTotal() int {
	return max(r.RuledOutTotal, r.ruledOutCount())
}

// notMatched counts, over a whole scan, the published records that were
// looked at and are no match of any port. The readable report gives the same
// figures in its closing notes; the XML document carries them under runstats
// (xmlTotals).
type notMatched struct {
	// conditional is how many were left out under a condition the scan
	// left open (Record.Conditional).
	conditional int
	// ruledOut is how many the scan ruled out (Record.RuledOutTotal), and
	// ruledOutExploited how many of those are known to be exploited, each
	// of which is listed under its port (Record.RuledOut).
	ruledOut          int
	ruledOutExploited int
}

// countNotMatched adds up the records not matched over the ports of a scan.
func countNotMatched(records []Record) notMatched {
	var total notMatched
	for _, rec := range records {
		total.conditional += rec.Conditional
		total.ruledOut += rec.ruledOutTotal()
		total.ruledOutExploited += rec.ruledOutCount()
	}
	return total
}
