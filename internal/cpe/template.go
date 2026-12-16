package cpe

import (
	"fmt"
	"regexp"
	"strings"
)

// templateRef finds $1, ${1} and ${name} in a product name, the same
// references the fingerprint database allows.
var templateRef = regexp.MustCompile(`\$(\d+|\{[A-Za-z0-9_]+\})`)

// wholeRef matches a value that is nothing but one reference.
var wholeRef = regexp.MustCompile(`^\$(\d+|\{[A-Za-z0-9_]+\})$`)

// template is a product row whose name has capture-group references, such
// as "Neo4j ($2 edition)".
type template struct {
	// pattern matches the names the row covers, with one capture group per
	// reference; nil for a row that is nothing but a reference, which
	// stands for free text and covers none.
	pattern *regexp.Regexp
	// refs names the reference behind each capture group, in order: "2"
	// for $2 or ${2}.
	refs []string
	// index is the row's position in Table.products.
	index int
}

// refName returns the name inside a reference: "2" for "$2" and "${2}".
func refName(ref string) string {
	return strings.Trim(strings.TrimPrefix(ref, "$"), "{}")
}

// newTemplate compiles a product name with capture-group references into a
// pattern that matches the names it expands to. The pattern is nil when the
// name has no text of its own, because such a row stands for whatever the
// service said and must not match every product.
func newTemplate(name string, index int) template {
	tpl := template{index: index}
	var b strings.Builder
	literal := false
	last := 0
	addText := func(text string) {
		if text != "" {
			b.WriteString(regexp.QuoteMeta(text))
			literal = literal || strings.TrimSpace(text) != ""
		}
	}
	b.WriteString(`(?i)^`)
	for _, m := range templateRef.FindAllStringIndex(name, -1) {
		addText(name[last:m[0]])
		b.WriteString(`(.+?)`)
		tpl.refs = append(tpl.refs, refName(name[m[0]:m[1]]))
		last = m[1]
	}
	addText(name[last:])
	b.WriteString(`$`)
	if literal {
		tpl.pattern = regexp.MustCompile(b.String())
	}
	return tpl
}

// match reports whether the row covers a product name as a scan reports
// it, and returns what the name said in place of each reference, by
// reference name.
func (tpl template) match(name string) (map[string]string, bool) {
	if tpl.pattern == nil {
		return nil, false
	}
	groups := tpl.pattern.FindStringSubmatch(name)
	if groups == nil {
		return nil, false
	}
	captured := make(map[string]string, len(tpl.refs))
	for i, ref := range tpl.refs {
		captured[ref] = groups[i+1]
	}
	return captured, true
}

// checkEditions validates a row's editions list. Each value is either an
// edition word (see IsEditionWord) or one reference that the row's own name
// carries.
func checkEditions(name string, editions []string) error {
	for _, edition := range editions {
		if wholeRef.MatchString(edition) {
			if !hasRef(name, refName(edition)) {
				return fmt.Errorf("%q: edition %s refers to a capture group the product name does not carry", name, edition)
			}
			continue
		}
		if !IsEditionWord(edition) {
			return fmt.Errorf("%q: edition %q must be a word of lower-case letters, digits, '-', '.', '_' and '+', or one reference such as $2", name, edition)
		}
	}
	return nil
}

// hasRef reports whether a product name carries the reference of this name.
func hasRef(name, ref string) bool {
	for _, found := range templateRef.FindAllString(name, -1) {
		if refName(found) == ref {
			return true
		}
	}
	return false
}

// editionMarks are the characters an edition word may hold beside
// lower-case letters and digits.
const editionMarks = "-._+"

// IsEditionWord reports whether s could be an edition or build word as
// vulnerability records spell one, with any quoting removed: a bounded run
// of lower-case letters, digits, '-', '.', '_' and '+', such as
// "enterprise", "node.js" or "open_source".
func IsEditionWord(s string) bool {
	if s == "" || s == NotApplicable || len(s) > maxValueLen {
		return false
	}
	for _, r := range s {
		letterOrDigit := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !letterOrDigit && !strings.ContainsRune(editionMarks, r) {
			return false
		}
	}
	return true
}

// expandEditions replaces each reference in a row's editions with what the
// product name said, in lower case. The name is the service's own text, so
// a captured value that is not a plain word is dropped rather than trusted.
// The result is a new list; the row's own list is not changed.
func expandEditions(editions []string, captured map[string]string) []string {
	if len(editions) == 0 {
		return nil
	}
	out := make([]string, 0, len(editions))
	for _, edition := range editions {
		if wholeRef.MatchString(edition) {
			edition = strings.ToLower(strings.TrimSpace(captured[refName(edition)]))
			if !IsEditionWord(edition) {
				continue
			}
		}
		out = append(out, edition)
	}
	return out
}
