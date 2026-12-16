package cpe

import "strings"

// Release is a version string split the way the CPE dictionary files a
// release: the dotted numbers as the version, and whatever follows them as
// the update. "9.6p1" is version "9.6" with update "p1".
type Release struct {
	// Numbers is the leading run of dotted numbers, for example "2.4.69".
	// It is empty when the string does not start with a number.
	Numbers string
	// Suffix is what follows the numbers, lower case, with separators and
	// every other character that is not a letter or a digit removed:
	// "p1", "rc1", "0ubuntu0.22.04.1" becomes "0ubuntu022041".
	Suffix string
}

// maxUpdateLetters and maxUpdateDigits bound the suffixes that are written
// into a name's update component: a short word and a short number, such as
// "p1", "rc2", "beta10" or "sp1". A longer suffix is a build or package
// revision, which the dictionary does not file as an update.
const (
	maxUpdateLetters = 10
	maxUpdateDigits  = 4
)

// SplitVersion splits a version as a service states it. A leading "v" is
// dropped ("v1.2.3" is read as "1.2.3").
func SplitVersion(version string) Release {
	s := strings.TrimSpace(version)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && isDigit(s[1]) {
		s = s[1:]
	}
	end := numbersEnd(s)
	return Release{Numbers: s[:end], Suffix: cleanSuffix(s[end:])}
}

// numbersEnd returns the length of the leading run of dotted numbers in s.
// A full stop counts only when a digit follows it, so "1.2." ends at "1.2".
func numbersEnd(s string) int {
	end := 0
	for i := 0; i < len(s); i++ {
		switch {
		case isDigit(s[i]):
			end = i + 1
		case s[i] == '.' && i > 0 && isDigit(s[i-1]) && i+1 < len(s) && isDigit(s[i+1]):
		default:
			return end
		}
	}
	return end
}

// cleanSuffix lower-cases a suffix and keeps only its letters and digits.
func cleanSuffix(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if b.Len() >= maxValueLen {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Update returns the suffix when it reads as an update the dictionary would
// file (letters then an optional short number), and "" otherwise.
func (r Release) Update() string {
	letters := 0
	for letters < len(r.Suffix) && !isDigit(r.Suffix[letters]) {
		letters++
	}
	digits := len(r.Suffix) - letters
	if letters == 0 || letters > maxUpdateLetters || digits > maxUpdateDigits {
		return ""
	}
	for i := letters; i < len(r.Suffix); i++ {
		if !isDigit(r.Suffix[i]) {
			return ""
		}
	}
	return r.Suffix
}

// isDigit reports whether c is an ASCII digit.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// ForRelease builds the name of the release a service stated. The dotted
// numbers become the version and a short suffix becomes the update. A
// version that does not start with a number is kept whole as the version.
func ForRelease(id ID, version string) Name {
	release := SplitVersion(version)
	if release.Numbers == "" {
		return NewName(id, version, "")
	}
	return NewName(id, release.Numbers, release.Update())
}
