package vuln

import (
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// Limits on a version string, so text a service or a data file sends cannot
// make comparison slow or overflow.
const (
	// maxVersionLen is the longest version string that is compared.
	maxVersionLen = 80
	// maxVersionNumbers is the most dotted numbers a version may have.
	maxVersionNumbers = 16
)

// Version is a version string prepared for comparison: its dotted numbers,
// and whatever followed them. "9.6p1" is the numbers 9 and 6 with the suffix
// "p1"; "2.4.69" is three numbers and no suffix.
type Version struct {
	// Numbers are the leading dotted numbers.
	Numbers []uint64
	// Suffix is the rest, lower case, letters and digits only.
	Suffix string
}

// ParseVersion prepares a version for comparison. It reports false when the
// string does not start with a number (after an optional "v"), is too long,
// or holds a number too large to compare; such a version matches no range.
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxVersionLen {
		return Version{}, false
	}
	release := cpe.SplitVersion(s)
	if release.Numbers == "" {
		return Version{}, false
	}
	fields := strings.Split(release.Numbers, ".")
	if len(fields) > maxVersionNumbers {
		return Version{}, false
	}
	v := Version{Numbers: make([]uint64, 0, len(fields)), Suffix: release.Suffix}
	for _, field := range fields {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return Version{}, false
		}
		v.Numbers = append(v.Numbers, n)
	}
	return v, true
}

// compareNumbers orders two runs of dotted numbers. A missing number counts
// as zero, so 2.4 and 2.4.0 are equal.
func compareNumbers(a, b []uint64) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y uint64
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// preReleaseWords are suffix words that mark a build made before the
// release its numbers name: 2.0.0rc1 comes before 2.0.0.
var preReleaseWords = []string{"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "milestone", "nightly", "test", "cr"}

// preReleaseLetters are single letters that mark a pre-release only when a
// number follows them: "a1", "b2" and "m3" are an alpha, a beta and a
// milestone, while a bare "a" or "b" is a later patch letter.
const preReleaseLetters = "abm"

// isPreRelease reports whether a suffix marks a build made before the
// release its numbers name.
func isPreRelease(suffix string) bool {
	word, rest := leadingLetters(suffix)
	if word == "" {
		return false
	}
	for _, w := range preReleaseWords {
		if word == w {
			return true
		}
	}
	return len(word) == 1 && strings.Contains(preReleaseLetters, word) && rest != ""
}

// leadingLetters splits a suffix into its leading letters and the rest.
func leadingLetters(suffix string) (letters, rest string) {
	i := 0
	for i < len(suffix) && (suffix[i] < '0' || suffix[i] > '9') {
		i++
	}
	return suffix[:i], suffix[i:]
}

// suffixRank places a suffix relative to the plain release: a pre-release
// before it, no suffix on it, and anything else (a patch level such as "p1"
// or a letter such as "k") after it.
func suffixRank(suffix string) int {
	switch {
	case suffix == "":
		return 0
	case isPreRelease(suffix):
		return -1
	default:
		return 1
	}
}

// compareSuffixes orders two suffixes that follow the same numbers.
func compareSuffixes(a, b string) int {
	if ra, rb := suffixRank(a), suffixRank(b); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	for a != "" && b != "" {
		var ta, tb string
		ta, a = nextToken(a)
		tb, b = nextToken(b)
		if c := compareTokens(ta, tb); c != 0 {
			return c
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	default:
		return 1
	}
}

// nextToken cuts the next run of digits or the next run of letters from a
// suffix.
func nextToken(s string) (token, rest string) {
	digits := s[0] >= '0' && s[0] <= '9'
	i := 1
	for i < len(s) && (s[i] >= '0' && s[i] <= '9') == digits {
		i++
	}
	return s[:i], s[i:]
}

// compareTokens orders two tokens: numbers by value, words by spelling, and
// a number before a word.
func compareTokens(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
		return 0
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

// Compare orders two versions exactly: first by their numbers, then by
// their suffixes, with a pre-release before the plain release and a patch
// level after it. It returns -1, 0 or 1.
func Compare(a, b Version) int {
	if c := compareNumbers(a.Numbers, b.Numbers); c != 0 {
		return c
	}
	return compareSuffixes(a.Suffix, b.Suffix)
}

// compareToBound orders an observed version against the bound of a
// published range. It differs from Compare in one way: a bound with no
// suffix stands for the whole release of that number, so 9.8p1 is equal to
// the bound 9.8, as the publishers of such ranges mean it. A pre-release of
// the bound's number is still below it.
func compareToBound(observed, bound Version) int {
	if c := compareNumbers(observed.Numbers, bound.Numbers); c != 0 {
		return c
	}
	if bound.Suffix == "" {
		if isPreRelease(observed.Suffix) {
			return -1
		}
		return 0
	}
	return compareSuffixes(observed.Suffix, bound.Suffix)
}
