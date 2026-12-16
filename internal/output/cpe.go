package output

import (
	"fmt"
	"strings"
)

// This file turns a product identifier from the form RaadMap stores (a CPE
// 2.3 formatted string, "cpe:2.3:a:vendor:product:version:...") into the
// older URI form ("cpe:/a:vendor:product:version"), which is the form readers
// of the XML layout expect in a cpe element. The conversion follows the CPE
// Naming Specification 2.3 (NIST Interagency Report 7695): section 6.2 for
// the formatted string and section 6.1.2 for binding a name to a URI.

// The CPE 2.3 formatted string.
const (
	// cpeFormattedPrefix begins every formatted string.
	cpeFormattedPrefix = "cpe:2.3:"
	// cpeURIPrefix begins every URI.
	cpeURIPrefix = "cpe:/"
	// cpeAttributes is how many attributes follow the prefix: part, vendor,
	// product, version, update, edition, language, software edition, target
	// software, target hardware and other.
	cpeAttributes = 11
	// cpeEditionIndex is the position of the edition attribute and
	// cpeLanguageIndex of the language attribute.
	cpeEditionIndex  = 5
	cpeLanguageIndex = 6
	// cpeAny matches any value; a URI writes it as an empty component.
	cpeAny = "*"
	// cpeNotApplicable says the attribute has no value; both forms write it
	// as a hyphen.
	cpeNotApplicable = "-"
	// cpePackMark separates the five values packed into a URI's edition
	// component.
	cpePackMark = "~"
)

// cpeURI converts a CPE 2.3 formatted string to its URI form. It returns
// false when s is not a well-formed formatted string, in which case the
// caller keeps s as it is.
func cpeURI(s string) (string, bool) {
	if !strings.HasPrefix(s, cpeFormattedPrefix) {
		return "", false
	}
	attributes := splitUnescaped(s[len(cpeFormattedPrefix):], ':')
	if len(attributes) != cpeAttributes {
		return "", false
	}
	values := make([]string, cpeAttributes)
	for i, attribute := range attributes {
		value, ok := cpeURIValue(attribute)
		if !ok {
			return "", false
		}
		values[i] = value
	}
	components := append([]string(nil), values[:cpeEditionIndex]...)
	components = append(components, packEdition(values[cpeEditionIndex], values[cpeLanguageIndex+1:]), values[cpeLanguageIndex])
	for len(components) > 0 && components[len(components)-1] == "" {
		components = components[:len(components)-1]
	}
	return cpeURIPrefix + strings.Join(components, ":"), true
}

// packEdition builds the edition component of a URI. The URI form has no
// components for the four attributes after language, so when any of them has
// a value all five are packed into the edition component, each after a tilde.
func packEdition(edition string, extended []string) string {
	if strings.Join(extended, "") == "" {
		return edition
	}
	return cpePackMark + edition + cpePackMark + strings.Join(extended, cpePackMark)
}

// splitUnescaped splits s at each separator that no backslash precedes.
func splitUnescaped(s string, separator byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case escapeLead:
			i++
		case separator:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// cpeURIValue converts one attribute value of a formatted string to the form
// a URI component takes. "Any" becomes empty; a hyphen alone stays; letters,
// digits, the underscore, the hyphen and the full stop pass unchanged; a
// character quoted with a backslash is percent-encoded, except the hyphen and
// full stop, which a URI writes plainly; the unquoted wildcards "?" and "*"
// become %01 and %02. It returns false for a value the formatted string does
// not allow: a lone backslash at its end, or any other unquoted character.
func cpeURIValue(value string) (string, bool) {
	if value == cpeAny {
		return "", true
	}
	if value == cpeNotApplicable {
		return cpeNotApplicable, true
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == escapeLead:
			i++
			if i == len(value) {
				return "", false
			}
			b.WriteString(percentEncode(value[i]))
		case c == '?':
			b.WriteString("%01")
		case c == '*':
			b.WriteString("%02")
		case isAlphanumeric(c) || c == '_' || c == '-' || c == '.':
			b.WriteByte(c)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// percentEncode writes a quoted character as a URI component carries it: the
// hyphen and full stop plainly, any other as %XX in lower-case hexadecimal.
func percentEncode(c byte) string {
	if c == '-' || c == '.' {
		return string(c)
	}
	return fmt.Sprintf("%%%02x", c)
}

// isAlphanumeric reports whether c is an ASCII letter or digit.
func isAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
