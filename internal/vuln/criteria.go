package vuln

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// Criterion is one published statement of which releases of a product a
// vulnerability affects. It is either a range (Version is cpe.Any and at
// least one bound is set), every release (Version is cpe.Any and no bound is
// set), one release (Version names it, Update narrows it), or no release in
// particular (Version is cpe.NotApplicable), which matches nothing.
type Criterion struct {
	// Version and Update are the version and update components of the
	// published product name. An empty value is read as cpe.Any.
	Version string `json:"v,omitempty"`
	Update  string `json:"u,omitempty"`
	// The four bounds of a published range. At most one start and one end
	// is set.
	StartIncluding string `json:"si,omitempty"`
	StartExcluding string `json:"se,omitempty"`
	EndIncluding   string `json:"ei,omitempty"`
	EndExcluding   string `json:"ee,omitempty"`
	// With lists the products ("part:vendor:product") the statement names
	// beside this one, when it applies only in combination: for example
	// the operating system a fault is limited to. Empty for a statement
	// that applies to the product on its own.
	With []string `json:"with,omitempty"`
	// Only lists the edition and build words the published name limits
	// the statement to (see cpe.Name.Limits): for example "enterprise",
	// or "jenkins" for a plug-in filed under the product's own name.
	// Empty for a statement about every edition and build.
	Only []string `json:"only,omitempty"`
}

// hasRange reports whether any bound is set.
func (c Criterion) hasRange() bool {
	return c.StartIncluding != "" || c.StartExcluding != "" || c.EndIncluding != "" || c.EndExcluding != ""
}

// namesNoRelease reports whether the statement names the product with no
// release at all (its version is cpe.NotApplicable): its publisher did not
// say which releases are affected. No version can be held against such a
// statement, so it is never met by a version; see Matches and unmetBy.
func (c Criterion) namesNoRelease() bool { return c.Version == cpe.NotApplicable }

// isAny reports whether a component stands for every value.
func isAny(component string) bool { return component == "" || component == cpe.Any }

// Matches reports whether the statement covers the version a service
// stated. raw is the version as stated; parsed and ok are ParseVersion's
// results for it.
func (c Criterion) Matches(raw string, parsed Version, ok bool) bool {
	switch {
	case c.namesNoRelease():
		// The publisher did not say which releases are affected, so no
		// version can be held against the statement. Listing it as a
		// match for every version would report a fault on releases it
		// may never have touched. The matcher treats it as a condition
		// left open instead (condition.go).
		return false
	case !isAny(c.Version):
		return c.matchesRelease(raw, parsed, ok)
	case c.hasRange():
		return ok && c.inRange(parsed)
	default:
		// Every release is affected.
		return strings.TrimSpace(raw) != ""
	}
}

// inRange applies the published bounds to an observed version. A bound
// with no suffix stands for the whole release of that number (see
// compareToBound). A bound that cannot be read as a version makes the
// statement match nothing, because guessing at it could report a fault that
// is not there.
func (c Criterion) inRange(observed Version) bool {
	checks := []struct {
		bound string
		// allowed reports whether the comparison result keeps the version
		// inside the range.
		allowed func(cmp int) bool
	}{
		{c.StartIncluding, func(cmp int) bool { return cmp >= 0 }},
		{c.StartExcluding, func(cmp int) bool { return cmp > 0 }},
		{c.EndIncluding, func(cmp int) bool { return cmp <= 0 }},
		{c.EndExcluding, func(cmp int) bool { return cmp < 0 }},
	}
	for _, check := range checks {
		if check.bound == "" {
			continue
		}
		bound, ok := ParseVersion(check.bound)
		if !ok || !check.allowed(compareToBound(observed, bound)) {
			return false
		}
	}
	return true
}

// matchesRelease applies a statement that names one release.
func (c Criterion) matchesRelease(raw string, parsed Version, ok bool) bool {
	named, namedOK := ParseVersion(unquote(c.Version))
	if !ok || !namedOK {
		// Not numbers on one side: only the same spelling matches.
		return strings.EqualFold(strings.TrimSpace(raw), unquote(c.Version)) && isAny(c.Update)
	}
	if compareNumbers(parsed.Numbers, named.Numbers) != 0 {
		return false
	}
	switch {
	case isAny(c.Update):
		// Any update of the named release; when the name itself carries a
		// suffix ("1.0.2k"), the observed suffix must be that one.
		return named.Suffix == "" || parsed.Suffix == named.Suffix
	case c.Update == cpe.NotApplicable:
		// The release as first issued, with no update.
		return parsed.Suffix == named.Suffix
	default:
		return parsed.Suffix == named.Suffix+cleanUpdate(c.Update)
	}
}

// unquote removes the backslashes a product name puts before punctuation.
func unquote(component string) string {
	return strings.ReplaceAll(component, `\`, "")
}

// cleanUpdate reduces an update component to lower-case letters and digits,
// the same form a parsed version's suffix has.
func cleanUpdate(update string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(update) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
