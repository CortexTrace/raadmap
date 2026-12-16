// Package cpe turns the product names RaadMap reports into Common Platform
// Enumeration (CPE) 2.3 names, the product identifiers public vulnerability
// records are filed under.
//
// The names come from db/cpe.yaml, a table that maps every product and
// operating system the fingerprint database reports to the vendor and
// product spelling the official CPE dictionary uses. The formatted-string
// layout follows NIST Interagency Report 7695, section 6.2.
package cpe

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// Prefix opens every CPE 2.3 formatted string (NISTIR 7695 section 6.2).
const Prefix = "cpe:2.3:"

// Logical values a component may hold instead of text (NISTIR 7695 section 5.3).
const (
	// Any matches every value; it is also what an unknown component holds.
	Any = "*"
	// NotApplicable says the component has no value for this product.
	NotApplicable = "-"
)

// Parts a name may describe.
const (
	// PartApplication marks software that runs on an operating system.
	PartApplication = "a"
	// PartOS marks an operating system.
	PartOS = "o"
	// PartHardware marks a device.
	PartHardware = "h"
)

// componentCount is the number of components after the prefix: part, vendor,
// product, version, update, edition, language, software edition, target
// software, target hardware and other.
const componentCount = 11

// minComponents is the fewest components Parse accepts: part, vendor and
// product. The rest are read as Any.
const minComponents = 3

// maxValueLen bounds one component, so a name built from a service's own
// words cannot grow without limit.
const maxValueLen = 80

// ID names a product without a version: the part, vendor and product
// components. It is the key vulnerability records are indexed by.
type ID struct {
	// Part is PartApplication, PartOS or PartHardware.
	Part string
	// Vendor and Product are spelt as the CPE dictionary spells them.
	Vendor  string
	Product string
}

// String renders the identifier as "part:vendor:product", the form used in
// db/cpe.yaml and as the key of the vulnerability index.
func (id ID) String() string {
	return id.Part + ":" + id.Vendor + ":" + id.Product
}

// ParseID reads "part:vendor:product", for example "a:openbsd:openssh".
func ParseID(s string) (ID, error) {
	fields := strings.Split(s, ":")
	if len(fields) != minComponents {
		return ID{}, fmt.Errorf("product identifier %q must be part:vendor:product", s)
	}
	id := ID{Part: fields[0], Vendor: fields[1], Product: fields[2]}
	if err := id.validate(); err != nil {
		return ID{}, fmt.Errorf("product identifier %q: %w", s, err)
	}
	return id, nil
}

// validate checks the part and that the vendor and product use only the
// characters a formatted string carries without quoting.
func (id ID) validate() error {
	switch id.Part {
	case PartApplication, PartOS, PartHardware:
	default:
		return fmt.Errorf("part must be %q, %q or %q", PartApplication, PartOS, PartHardware)
	}
	for field, value := range map[string]string{"vendor": id.Vendor, "product": id.Product} {
		if value == "" || value == Any || value == NotApplicable {
			return fmt.Errorf("%s is missing", field)
		}
		if len(value) > maxValueLen {
			return fmt.Errorf("%s is longer than %d characters", field, maxValueLen)
		}
		for _, r := range value {
			if !isUnreserved(r) || isUpper(r) {
				return fmt.Errorf("%s has %q; use lower-case letters, digits, '-', '.' and '_'", field, r)
			}
		}
	}
	return nil
}

// Name is a CPE 2.3 name. Each component holds its formatted-string form:
// lower case, with any punctuation other than '-', '.' and '_' quoted by a
// backslash, or one of the logical values Any and NotApplicable.
type Name struct {
	// ID holds the part, vendor and product.
	ID
	// Version and Update are the release, for example "9.6" and "p1".
	Version string
	Update  string
	// Rest holds the six remaining components in order: edition, language,
	// software edition, target software, target hardware and other.
	Rest [componentCount - 5]string
}

// Positions in Name.Rest of the components that narrow a name to one edition
// or build of the product (NISTIR 7695 section 5.3.3). The language and
// "other" components, at positions 1 and 5, are not read.
const (
	// restEdition is the edition component, which older names use for an
	// edition or a platform, for example "win32".
	restEdition = 0
	// restSoftwareEdition is the software edition, for example "enterprise".
	restSoftwareEdition = 2
	// restTargetSoftware is the software the product is built for, for
	// example "node.js" for a package or "jenkins" for a plug-in.
	restTargetSoftware = 3
	// restTargetHardware is the hardware the product is built for, for
	// example "arm64".
	restTargetHardware = 4
)

// limitPositions lists the positions in Name.Rest that Limits reads.
var limitPositions = []int{restEdition, restSoftwareEdition, restTargetSoftware, restTargetHardware}

// Limits returns the values that narrow the name to one edition or build of
// the product: its edition, software edition, target software and target
// hardware components, where they are set. The values are returned without
// quoting, sorted and without repeats. A name that covers every edition and
// build returns nil.
//
// A vulnerability record uses these components to say, for example, that a
// fault is in the enterprise edition only, or in a plug-in for another
// program that happens to be filed under the same vendor and product.
func (n Name) Limits() []string {
	var limits []string
	for _, position := range limitPositions {
		value := strings.ReplaceAll(n.Rest[position], `\`, "")
		if value == "" || value == Any || value == NotApplicable || slices.Contains(limits, value) {
			continue
		}
		limits = append(limits, value)
	}
	slices.Sort(limits)
	return limits
}

// NewName builds the name of one release of a product. An empty version or
// update becomes Any.
func NewName(id ID, version, update string) Name {
	n := Name{ID: id, Version: bindValue(version), Update: bindValue(update)}
	for i := range n.Rest {
		n.Rest[i] = Any
	}
	return n
}

// String renders the name as a CPE 2.3 formatted string with all eleven
// components, for example "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*".
func (n Name) String() string {
	parts := make([]string, 0, componentCount)
	parts = append(parts, orAny(n.Part), orAny(n.Vendor), orAny(n.Product), orAny(n.Version), orAny(n.Update))
	for _, v := range n.Rest {
		parts = append(parts, orAny(v))
	}
	return Prefix + strings.Join(parts, ":")
}

// orAny reads an empty component as Any.
func orAny(v string) string {
	if v == "" {
		return Any
	}
	return v
}

// Parse reads a CPE 2.3 formatted string. A shortened string that stops
// after the product, version or any later component is accepted, and the
// missing components are read as Any.
//
// The name can be a word of the command line ("vuln lookup -cpe"), so an
// error repeats it, and the character at fault, as every command repeats a
// word the user typed (output.EchoQuoted).
func Parse(s string) (Name, error) {
	lower := strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(lower, Prefix) {
		return Name{}, fmt.Errorf("%s is not a CPE 2.3 name: it must start with %q", output.EchoQuoted(s), Prefix)
	}
	fields, err := splitComponents(lower[len(Prefix):])
	if err != nil {
		return Name{}, fmt.Errorf("%s: %w", output.EchoQuoted(s), err)
	}
	if len(fields) < minComponents || len(fields) > componentCount {
		return Name{}, fmt.Errorf("%s has %d components; a CPE 2.3 name has %d to %d", output.EchoQuoted(s), len(fields), minComponents, componentCount)
	}
	for len(fields) < componentCount {
		fields = append(fields, Any)
	}
	n := Name{ID: ID{Part: fields[0], Vendor: fields[1], Product: fields[2]}, Version: orAny(fields[3]), Update: orAny(fields[4])}
	for i := range n.Rest {
		n.Rest[i] = orAny(fields[5+i])
	}
	switch n.Part {
	case PartApplication, PartOS, PartHardware:
	default:
		return Name{}, fmt.Errorf("%s: part must be %q, %q or %q", output.EchoQuoted(s), PartApplication, PartOS, PartHardware)
	}
	if n.Vendor == Any || n.Product == Any || n.Vendor == NotApplicable || n.Product == NotApplicable {
		return Name{}, fmt.Errorf("%s: the vendor and the product must be named", output.EchoQuoted(s))
	}
	return n, nil
}

// splitComponents cuts a component list at every colon that is not quoted
// by a backslash, and refuses characters a formatted string may not carry.
func splitComponents(list string) ([]string, error) {
	var fields []string
	var current strings.Builder
	quoted := false
	for _, r := range list {
		switch {
		case quoted:
			current.WriteRune(r)
			quoted = false
		case r == '\\':
			current.WriteRune(r)
			quoted = true
		case r == ':':
			fields = append(fields, current.String())
			current.Reset()
		case isUnreserved(r) || r == '*' || r == '?':
			current.WriteRune(r)
		default:
			return nil, fmt.Errorf("character %s must be quoted with a backslash", output.EchoQuoted(string(r)))
		}
	}
	if quoted {
		return nil, errors.New("the name ends inside a quoted character")
	}
	return append(fields, current.String()), nil
}

// bindValue turns free text, such as a version a service stated, into one
// formatted-string component: lower case, spaces as underscores, punctuation
// quoted, anything outside printable ASCII dropped, and bounded. Empty text
// and a lone hyphen become Any, because an unknown value is not "no value".
func bindValue(text string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(text)) {
		if b.Len() >= maxValueLen {
			break
		}
		switch {
		case r == ' ':
			b.WriteByte('_')
		case isUnreserved(r):
			b.WriteRune(r)
		case isQuotable(r):
			b.WriteByte('\\')
			b.WriteRune(r)
		}
	}
	if v := b.String(); v != "" && v != NotApplicable {
		return v
	}
	return Any
}

// isUnreserved reports whether r may appear unquoted in a component: a
// letter, a digit, a hyphen, a full stop or an underscore.
func isUnreserved(r rune) bool {
	return (r >= 'a' && r <= 'z') || isUpper(r) || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_'
}

// isUpper reports whether r is an upper-case ASCII letter.
func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }

// quotable lists the punctuation a component may carry behind a backslash:
// the escape itself, the two special characters and the "punc" set.
const quotable = `\*?!"#$%&'()+,/:;<=>@[]^` + "`" + `{|}~`

// isQuotable reports whether r is punctuation that must be quoted.
func isQuotable(r rune) bool {
	return r < 0x80 && strings.ContainsRune(quotable, r)
}
