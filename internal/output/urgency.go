package output

import "sort"

// This file is the one home of the order vulnerabilities are reported in and
// of the rule for shortening a list. The matcher, every format that lists
// vulnerabilities and the lookup command all call it, so they cannot drift
// apart.
//
// The reporting order is:
//
//  1. every match known to be exploited, whatever its scope;
//  2. the matches with no scope: what may apply to the service itself;
//  3. the scoped matches, each kind together so that it sits under the one
//     line that explains it: those that need a module, then the client-side
//     ones, then any scope this version does not know.
//
// Within each: the highest score, then the highest likelihood of
// exploitation, then the most recently published, then by identifier and
// product so the order never depends on chance.
//
// A limit keeps the matches known to be exploited, all of them, and then
// the highest scores, whatever their scope; what it keeps is listed in the
// reporting order (see Shorten).

// DefaultVulnerabilityLimit is the most vulnerabilities a scan lists for one
// port unless it is told otherwise (the scan option --vuln-limit). Every
// match known to be exploited is listed beyond it.
const DefaultVulnerabilityLimit = 50

// MoreUrgent reports whether a is reported before b. It is the one
// comparator behind every list of vulnerabilities RaadMap writes.
func MoreUrgent(a, b Vulnerability) bool {
	switch {
	case a.KnownExploited != b.KnownExploited:
		return a.KnownExploited
	case ListSection(a) != ListSection(b):
		return ListSection(a) < ListSection(b)
	case a.Score != b.Score:
		return a.Score > b.Score
	case a.Likelihood != b.Likelihood:
		return a.Likelihood > b.Likelihood
	case a.Published != b.Published:
		return a.Published > b.Published
	case a.ID != b.ID:
		return a.ID < b.ID
	default:
		return a.Product < b.Product
	}
}

// SortVulnerabilities puts a list in reporting order, in place; see
// MoreUrgent.
func SortVulnerabilities(list []Vulnerability) {
	sort.SliceStable(list, func(i, j int) bool { return MoreUrgent(list[i], list[j]) })
}

// ListSection says which part of a sorted list an entry sits in, as one of
// the ScopeKind constants. A match known to be exploited sits with the
// unscoped ones at the head of the list (ScopeKindService) whatever its
// scope; every other match sits with its kind of scope. A reader prints
// ScopeHeading above the first entry of each later section.
func ListSection(v Vulnerability) int {
	if v.KnownExploited {
		return ScopeKindService
	}
	return ScopeKind(v.Scope)
}

// keptBefore reports whether a limit keeps a rather than b when it can keep
// only one of them: a match known to be exploited before any other, then
// the higher score, then the one with no scope before a scoped one, then as
// MoreUrgent decides. The score comes before the scope so that a limit
// never drops a scoped match of a high score while it keeps an unscoped one
// of a lower score.
func keptBefore(a, b Vulnerability) bool {
	switch {
	case a.KnownExploited != b.KnownExploited:
		return a.KnownExploited
	case a.Score != b.Score:
		return a.Score > b.Score
	default:
		return MoreUrgent(a, b)
	}
}

// Shorten cuts a list to at most limit entries and returns what is kept in
// reporting order, as a new list. It keeps every match known to be
// exploited, even beyond the limit: no cut removes one. The rest of the
// room goes to the highest scores (see keptBefore). A limit of zero or less
// keeps every entry. The list given is not changed.
func Shorten(list []Vulnerability, limit int) []Vulnerability {
	kept := append([]Vulnerability(nil), list...)
	if limit > 0 && len(kept) > limit {
		sort.SliceStable(kept, func(i, j int) bool { return keptBefore(kept[i], kept[j]) })
		keep := limit
		for keep < len(kept) && kept[keep].KnownExploited {
			keep++
		}
		kept = kept[:keep]
	}
	SortVulnerabilities(kept)
	return kept
}

// Sorted returns a copy of a list in reporting order. The formats that
// write every entry of a record call it, so their lists are in that order
// whatever order the record holds them in.
func Sorted(list []Vulnerability) []Vulnerability {
	return Shorten(list, 0)
}

// CountScoped counts the vulnerabilities that carry a scope.
func CountScoped(list []Vulnerability) int {
	scoped := 0
	for _, v := range list {
		if v.Scope != "" {
			scoped++
		}
	}
	return scoped
}

// CountKnownExploited counts the vulnerabilities known to be exploited.
func CountKnownExploited(list []Vulnerability) int {
	exploited := 0
	for _, v := range list {
		if v.KnownExploited {
			exploited++
		}
	}
	return exploited
}

// CountConditioned counts the vulnerabilities listed with a condition that
// was left open (Vulnerability.Condition).
func CountConditioned(list []Vulnerability) int {
	conditioned := 0
	for _, v := range list {
		if v.Condition != "" {
			conditioned++
		}
	}
	return conditioned
}
