package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// outFile is one family file the converter writes, laid out as
// docs/DATABASE.md describes.
type outFile struct {
	Family       string     `yaml:"family"`
	Fingerprints []outEntry `yaml:"fingerprints"`
}

// outEntry is one converted fingerprint.
type outEntry struct {
	ID      string      `yaml:"id"`
	Service string      `yaml:"service"`
	Probe   string      `yaml:"probe"`
	Part    string      `yaml:"part,omitempty"`
	Layer   string      `yaml:"layer,omitempty"`
	Match   string      `yaml:"match"`
	Product string      `yaml:"product"`
	Version string      `yaml:"version,omitempty"`
	OS      string      `yaml:"os,omitempty"`
	Details []outDetail `yaml:"details,omitempty"`
	// Honeypot and Weight make the entry a honeypot signature
	// (fingerprint.Entry.Honeypot).
	Honeypot string    `yaml:"honeypot,omitempty"`
	Weight   float64   `yaml:"weight,omitempty"`
	Source   outSource `yaml:"source"`

	// examples are the texts the entry must match and the version each
	// must give; they are written to the examples file, not to the family.
	examples []example `yaml:"-"`
	// cpe is the product identifier the source gives, "part:vendor:product".
	cpe string `yaml:"-"`
}

// outDetail is one detail of a converted entry.
type outDetail struct {
	Match  string `yaml:"match"`
	Text   string `yaml:"text"`
	OnPart bool   `yaml:"on_part,omitempty"`
}

// outSource records where a converted entry came from.
type outSource struct {
	Kind   string `yaml:"kind"`
	Entry  string `yaml:"entry"`
	Detail string `yaml:"detail,omitempty"`
}

// example is one text an entry must match, with the version it must give.
type example struct {
	Text    string `yaml:"text"`
	Version string `yaml:"version,omitempty"`
}

// kindThirdParty is the source kind of every converted entry.
const kindThirdParty = "third-party"

// maxNameRunes bounds a product, version or system name written out by the
// converter, the bound the matcher applies to every value it reports.
const maxNameRunes = 80

// naming is what a converted entry reports, worked out from the values its
// source gives.
type naming struct {
	product string
	version string
	os      string
	device  string
	cpe     string
}

// nameFrom works out the product, version and operating system an entry
// reports from the values the source gives, in RaadMap's terms:
//
//   - the product is the service's product (or its family), with its
//     maker in front unless the name already carries it ("Microsoft IIS",
//     "OpenSSH");
//   - a source that names only the device or the system a service runs on
//     gives the device and the kind of server, "DrayTek SSH server";
//   - the operating system is the system's maker, product and version;
//   - the device is kept as a detail when it is not already the product.
func nameFrom(v map[string]string, word string) naming {
	var n naming
	product := first(v["service.product"], v["service.family"])
	switch {
	case product != "":
		n.product = withMaker(v["service.vendor"], product)
		n.cpe = cpeName(v["service.cpe23"])
	case first(v["hw.product"], v["hw.device"]) != "":
		maker := first(v["hw.vendor"], v["service.vendor"])
		n.product = withMaker(maker, first(v["hw.product"], v["hw.device"])) + " " + word
	case first(v["service.vendor"], v["hw.vendor"]) != "":
		n.product = first(v["service.vendor"], v["hw.vendor"]) + " " + word
	case first(v["os.product"], v["os.family"], v["os.device"]) != "":
		// Only the system is named: the service is reported as the kind
		// of server it is, and the system as its operating system.
		n.product = strings.ToUpper(word[:1]) + word[1:]
	}
	n.version = v["service.version"]
	if system := first(v["os.product"], v["os.family"]); system != "" {
		n.os = withMaker(v["os.vendor"], system)
		if ver := v["os.version"]; ver != "" && !strings.Contains(n.os, ver) {
			n.os += " " + ver
		}
		if strings.Contains(n.product, n.os) {
			n.os = ""
		}
	}
	if device := withMaker(v["hw.vendor"], first(v["hw.product"], v["hw.device"])); device != "" && !strings.Contains(n.product, device) {
		n.device = device
	}
	return n
}

// first returns the first value that is not empty.
func first(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// withMaker puts maker in front of name unless name already starts with
// the maker's first word.
func withMaker(maker, name string) string {
	maker, name = strings.TrimSpace(maker), strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if maker == "" || strings.EqualFold(maker, "unknown") {
		return name
	}
	word := strings.ToLower(strings.Fields(maker)[0])
	if strings.Contains(strings.ToLower(name), word) {
		return name
	}
	return maker + " " + name
}

// cpeShape matches the identifiers the sources write: "cpe:/a:vendor:product:version"
// in the older URI form.
var cpeShape = regexp.MustCompile(`^cpe:/([aho]):([^:]+):([^:]+)`)

// cpeName returns "part:vendor:product" of an identifier, or "" when it has
// no fixed vendor and product.
func cpeName(cpe string) string {
	m := cpeShape.FindStringSubmatch(cpe)
	if m == nil || strings.ContainsAny(m[2]+m[3], "{}$*") {
		return ""
	}
	return m[1] + ":" + m[2] + ":" + m[3]
}

// usable reports why a name cannot be written into the database, or ""
// when it can: the database keeps the text of a template in ASCII, and
// bounds every value.
func usable(name string) string {
	for _, r := range name {
		if r > unicode.MaxASCII || unicode.IsControl(r) {
			return "a name outside printable ASCII"
		}
	}
	if len([]rune(name)) > maxNameRunes {
		return "a name longer than the database reports"
	}
	return ""
}

// idMaker gives every converted entry an identifier unique in the database,
// built from its family and its product and never naming where it came
// from.
type idMaker struct {
	used map[string]int
}

// slugPart keeps the letters and digits of a name, in lower case.
var slugPart = regexp.MustCompile(`[^a-z0-9]+`)

// next returns a fresh identifier for an entry of family naming product.
func (m *idMaker) next(family, product string) string {
	if m.used == nil {
		m.used = make(map[string]int)
	}
	slug := strings.Trim(slugPart.ReplaceAllString(strings.ToLower(product), "-"), "-")
	if slug == "" || strings.Contains(slug, "$") {
		slug = "service"
	}
	if len(slug) > 40 {
		slug = strings.TrimRight(slug[:40], "-")
	}
	base := family + "-" + slug
	m.used[base]++
	if n := m.used[base]; n > 1 {
		return fmt.Sprintf("%s-%d", base, n)
	}
	return base
}

// sortFiles orders the families by name for a stable output.
func sortFiles(files map[string]*outFile) []*outFile {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]*outFile, 0, len(names))
	for _, name := range names {
		out = append(out, files[name])
	}
	return out
}
