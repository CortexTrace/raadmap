package fingerprint

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// maxFieldRunes caps a product, version or OS string taken from a server's
// answer, so a hostile service cannot flood the output.
const maxFieldRunes = 80

// yamlSuffix is the extension of database files.
const yamlSuffix = ".yaml"

// DB is a loaded, validated fingerprint database.
type DB struct {
	// Files are the families in file-name order.
	Files []File
	// entries are every fingerprint, specific entries before generic ones.
	entries []*Entry
	// byProbe holds, for each probe an entry is written for, the entries
	// tried on its answers in the order of entries: those written for it
	// and, for an HTTP probe, those written for ProbeErrorPage. errorPage
	// holds the latter alone, for an HTTP probe no entry names.
	byProbe   map[string][]*Entry
	errorPage []*Entry
	// signatures are the honeypot signatures (Entry.Honeypot), by probe;
	// they are kept out of entries and never identify a service.
	signatures map[string][]*Entry
}

// YAML files in the database folder that are not fingerprint families. Load
// skips them.
const (
	// ProductIdentifierFile is the table mapping product names to product
	// identifiers, which internal/cpe reads.
	ProductIdentifierFile = "cpe.yaml"
	// ComponentsFile is the table of each product's server programs, client
	// programs and optional modules, which internal/components reads.
	ComponentsFile = "components.yaml"
	// ConvertedIdentifierFile holds the product identifiers of the
	// fingerprints converted from third-party collections, in the layout of
	// ProductIdentifierFile; internal/cpe reads it beside that file.
	ConvertedIdentifierFile = "cpe-converted.yaml"
)

// Load reads every *.yaml file at the root of fsys except
// ProductIdentifierFile, ConvertedIdentifierFile and ComponentsFile,
// validates it, and returns the
// database. knownProbes lists the probe IDs entries may use.
func Load(fsys fs.FS, knownProbes []string) (*DB, error) {
	names, err := fs.Glob(fsys, "*"+yamlSuffix)
	if err != nil {
		return nil, err
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		return name == ProductIdentifierFile || name == ComponentsFile || name == ConvertedIdentifierFile
	})
	if len(names) == 0 {
		return nil, errors.New("fingerprint database is empty")
	}
	slices.Sort(names)
	db := &DB{}
	seen := make(map[string]string)
	var errs []error
	for _, name := range names {
		f, err := loadFile(fsys, name, knownProbes)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i := range f.Fingerprints {
			e := &f.Fingerprints[i]
			if prev, dup := seen[e.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: fingerprint id %q already used in %s", name, e.ID, prev))
			}
			seen[e.ID] = name
		}
		db.Files = append(db.Files, f)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	db.index()
	return db, nil
}

// loadFile parses and validates one family file.
func loadFile(fsys fs.FS, name string, knownProbes []string) (File, error) {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return File{}, err
	}
	var f File
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("%s: %w", name, err)
	}
	var errs []error
	if want := strings.TrimSuffix(path.Base(name), yamlSuffix); f.Family != want {
		errs = append(errs, fmt.Errorf("family %q must match the file name %q", f.Family, want))
	}
	if len(f.Fingerprints) == 0 {
		errs = append(errs, errors.New("no fingerprints"))
	}
	for _, o := range f.Observed {
		if !strings.Contains(o.Image, digestMarker) || o.Version == "" || o.Date == "" {
			errs = append(errs, fmt.Errorf("observation %q needs an image with digest, a version and a date", o.Image))
		}
	}
	for i := range f.Fingerprints {
		if err := f.Fingerprints[i].Validate(knownProbes); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return File{}, fmt.Errorf("%s: %w", name, errors.Join(errs...))
	}
	return f, nil
}

// index orders entries the way they are tried: RaadMap's own application
// entries, then its other specific ones; then the same two groups of the
// entries converted from third-party collections; then the generic
// entries, own before converted. So where an own entry and a converted one
// both match one answer, RaadMap's own observation wins. Within a group
// the order is file-name order, then the order within the file.
func (db *DB) index() {
	const (
		ownApplication = iota
		ownSpecific
		convertedApplication
		convertedSpecific
		ownGeneric
		convertedGeneric
		groups
	)
	var grouped [groups][]*Entry
	db.signatures = make(map[string][]*Entry)
	for fi := range db.Files {
		for ei := range db.Files[fi].Fingerprints {
			e := &db.Files[fi].Fingerprints[ei]
			if e.Honeypot != "" {
				db.signatures[e.Probe] = append(db.signatures[e.Probe], e)
				continue
			}
			group := ownSpecific
			switch {
			case e.Generic:
				group = ownGeneric
			case e.Layer == LayerApplication:
				group = ownApplication
			}
			if e.Source.Kind == KindThirdParty {
				group++
				if group != convertedGeneric {
					group++
				}
			}
			grouped[group] = append(grouped[group], e)
		}
	}
	db.entries = nil
	for g := range groups {
		db.entries = append(db.entries, grouped[g]...)
	}
	db.byProbe = make(map[string][]*Entry)
	db.errorPage = nil
	for _, e := range db.entries {
		if e.Probe == ProbeErrorPage {
			db.errorPage = append(db.errorPage, e)
		}
	}
	for _, e := range db.entries {
		if e.Probe == ProbeErrorPage {
			for id := range db.byProbe {
				if strings.HasPrefix(id, httpProbePrefix) {
					db.byProbe[id] = append(db.byProbe[id], e)
				}
			}
			continue
		}
		if _, seen := db.byProbe[e.Probe]; !seen && strings.HasPrefix(e.Probe, httpProbePrefix) {
			db.byProbe[e.Probe] = db.errorPageBefore(e)
		}
		db.byProbe[e.Probe] = append(db.byProbe[e.Probe], e)
	}
}

// errorPageBefore returns a fresh list of the ProbeErrorPage entries that
// come before e in the order of entries.
func (db *DB) errorPageBefore(e *Entry) []*Entry {
	var out []*Entry
	for _, other := range db.entries {
		if other == e {
			break
		}
		if other.Probe == ProbeErrorPage {
			out = append(out, other)
		}
	}
	return out
}

// tried returns the entries tried on an answer to probeID, in order.
func (db *DB) tried(probeID string) []*Entry {
	if list, ok := db.byProbe[probeID]; ok {
		return list
	}
	if strings.HasPrefix(probeID, httpProbePrefix) {
		return db.errorPage
	}
	return nil
}

// Len returns the number of fingerprints.
func (db *DB) Len() int { return len(db.entries) }

// Entries returns every fingerprint in the order they are tried.
func (db *DB) Entries() []*Entry { return db.entries }

// Result is a successful match.
type Result struct {
	// ID is the matching fingerprint's ID.
	ID string
	// Service, Product, Version and OS are the identification.
	Service string
	Product string
	Version string
	OS      string
	// Info joins what the entry's details found, for example
	// "protocol 10; authentication plugin caching_sha2_password".
	Info string
	// Generic reports whether a generic entry matched.
	Generic bool
	// Application reports whether the entry names an application rather
	// than the server that carries it (see LayerApplication).
	Application bool
	// Converted reports whether the entry was converted from a third-party
	// collection rather than written from RaadMap's own observation, an
	// RFC or a vendor's documentation. A converted match never replaces an
	// own one (see scan.Better).
	Converted bool
}

// Match returns the first entry for probeID that matches data: an
// application entry if one matches, else a specific entry, else a generic
// one.
//
// Regexes run over a byte-per-character view of the answer: every byte
// becomes the character with the same number (ISO 8859-1). So \xNN in a
// pattern matches the byte NN, and "." matches exactly one byte, even in
// binary answers. Captured values are mapped back to the original bytes,
// so UTF-8 text in an answer is reported as sent.
func (db *DB) Match(probeID string, data []byte) (Result, bool) {
	var first Result
	found := false
	db.each(probeID, data, func(r Result) bool {
		first, found = r, true
		return false
	})
	return first, found
}

// MatchAll returns every entry for probeID that matches data, in the order
// Match tries them. The scanner uses it to see both the application and
// the server that one answer names.
func (db *DB) MatchAll(probeID string, data []byte) []Result {
	var all []Result
	db.each(probeID, data, func(r Result) bool {
		all = append(all, r)
		return true
	})
	return all
}

// each calls yield with every entry that matches data, the answer probeID
// drew, until yield returns false. The entries tried are those written for
// probeID and, when the answer is an HTTP error page, those written for
// ProbeErrorPage.
func (db *DB) each(probeID string, data []byte, yield func(Result) bool) {
	if len(data) == 0 {
		return
	}
	subj := &subject{raw: data}
	for _, e := range db.tried(probeID) {
		if !subj.answers(e, probeID) {
			continue
		}
		text, m := subj.find(e)
		if m == nil {
			continue
		}
		result := Result{
			ID:          e.ID,
			Service:     e.Service,
			Product:     expand(e.re, e.Product, text, m),
			Version:     expand(e.re, e.Version, text, m),
			OS:          expand(e.re, e.OS, text, m),
			Info:        subj.details(e, text),
			Generic:     e.Generic,
			Application: e.Layer == LayerApplication,
			Converted:   e.Source.Kind == KindThirdParty,
		}
		if !yield(result) {
			return
		}
	}
}

// Signature is one honeypot signature an answer matched.
type Signature struct {
	// ID is the signature's entry ID; Honeypot the program it belongs to;
	// Weight what one match lends to the assessment (Entry.Weight).
	ID       string
	Honeypot string
	Weight   float64
	// Probe and Part are the answer and the part of it the signature
	// matched, which say what kind of default it is.
	Probe string
	Part  string
}

// Signatures returns the honeypot signatures data matches, data being the
// answer probeID drew. They never identify the service.
func (db *DB) Signatures(probeID string, data []byte) []Signature {
	if len(data) == 0 {
		return nil
	}
	var out []Signature
	subj := &subject{raw: data}
	for _, e := range db.signatures[probeID] {
		if _, m := subj.find(e); m != nil {
			out = append(out, Signature{ID: e.ID, Honeypot: e.Honeypot, Weight: e.Weight, Probe: e.Probe, Part: e.Part})
		}
	}
	return out
}

// SignatureCount returns the number of honeypot signatures loaded.
func (db *DB) SignatureCount() int {
	n := 0
	for _, list := range db.signatures {
		n += len(list)
	}
	return n
}

// ProbesNaming returns the IDs of the probes that have an entry whose
// product is exactly product, compared without regard to case. The
// scanner uses it to ask only the questions that can still tell it more
// about an application it has already named.
func (db *DB) ProbesNaming(product string) map[string]bool {
	ids := make(map[string]bool)
	for _, e := range db.entries {
		if strings.EqualFold(e.Product, product) {
			ids[e.Probe] = true
		}
	}
	return ids
}

// byteView encodes each byte of data as the character with that number, so
// the regex engine sees one character per byte.
func byteView(data []byte) []byte {
	out := make([]byte, 0, len(data)+len(data)/4)
	for _, b := range data {
		out = utf8.AppendRune(out, rune(b))
	}
	return out
}

// fromByteView reverses byteView: every character below 256 becomes that
// byte again. Template literals outside that range are kept as UTF-8.
func fromByteView(text []byte) []byte {
	out := make([]byte, 0, len(text))
	for _, r := range string(text) {
		if r < byteViewLimit {
			out = append(out, byte(r))
			continue
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

// byteViewLimit is one past the highest character byteView produces.
const byteViewLimit = 256

// expand fills a template from a match of re and bounds the result.
func expand(re *regexp.Regexp, tpl string, text []byte, m []int) string {
	if tpl == "" {
		return ""
	}
	out := re.Expand(nil, []byte(tpl), text, m)
	return clean(string(fromByteView(out)))
}

// clean bounds a value filled from an answer and folds its white space,
// keeping every other character as the service sent it (safetext.Field).
// A product or version that holds an escape character keeps it, for each
// output format to escape, so that a reader is shown it was sent instead of
// a product name with a character silently taken out.
func clean(s string) string {
	return safetext.Field(s, maxFieldRunes)
}
