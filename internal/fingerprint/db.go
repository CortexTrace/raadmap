package fingerprint

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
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
)

// Load reads every *.yaml file at the root of fsys except
// ProductIdentifierFile and ComponentsFile, validates it, and returns the
// database. knownProbes lists the probe IDs entries may use.
func Load(fsys fs.FS, knownProbes []string) (*DB, error) {
	names, err := fs.Glob(fsys, "*"+yamlSuffix)
	if err != nil {
		return nil, err
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		return name == ProductIdentifierFile || name == ComponentsFile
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

// index orders entries the way they are tried: application entries, then
// the other specific ones, then generic ones, each group in file-name
// order and then the order within the file.
func (db *DB) index() {
	var application, specific, generic []*Entry
	for fi := range db.Files {
		for ei := range db.Files[fi].Fingerprints {
			e := &db.Files[fi].Fingerprints[ei]
			switch {
			case e.Generic:
				generic = append(generic, e)
			case e.Layer == LayerApplication:
				application = append(application, e)
			default:
				specific = append(specific, e)
			}
		}
	}
	db.entries = append(append(application, specific...), generic...)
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
	for _, e := range db.entries {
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
			Info:        subj.details(e),
			Generic:     e.Generic,
			Application: e.Layer == LayerApplication,
		}
		if !yield(result) {
			return
		}
	}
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

// expand fills a template from a match of re and cleans the result.
func expand(re *regexp.Regexp, tpl string, text []byte, m []int) string {
	if tpl == "" {
		return ""
	}
	out := re.Expand(nil, []byte(tpl), text, m)
	return clean(string(fromByteView(out)))
}

// clean keeps printable characters only and bounds the length.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxFieldRunes {
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			n++
		}
	}
	return strings.TrimSpace(b.String())
}
