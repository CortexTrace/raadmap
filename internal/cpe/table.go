package cpe

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/fingerprint"
)

// FileName is the table's file name inside the database folder. The
// fingerprint loader skips the file of this name.
const FileName = fingerprint.ProductIdentifierFile

// file is the layout of db/cpe.yaml.
type file struct {
	// Dictionary records which dictionary the names were checked against.
	Dictionary Dictionary `yaml:"dictionary"`
	// Products maps the product names the fingerprint database reports.
	Products []line `yaml:"products"`
	// OperatingSystems maps the operating system names services state.
	OperatingSystems []line `yaml:"operating_systems"`
}

// Dictionary says where the vendor and product spellings were checked.
type Dictionary struct {
	// Name and URL identify the dictionary.
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	// Checked is the date the spellings were last checked, YYYY-MM-DD.
	Checked string `yaml:"checked"`
}

// line is one row of the table. Exactly one of Product and OS names the
// row, and exactly one of CPE and None says what it maps to.
type line struct {
	// Product is a product value exactly as a db/*.yaml file writes it,
	// capture-group references included.
	Product string `yaml:"product,omitempty"`
	// OS is an operating system name as a service states it.
	OS string `yaml:"os,omitempty"`
	// CPE lists "part:vendor:product" identifiers as the dictionary files
	// them today, the one with the newest releases first.
	CPE []string `yaml:"cpe,omitempty"`
	// MatchAlso lists older spellings that vulnerability records still
	// use although the dictionary has retired them or never listed them.
	// They are searched for vulnerabilities but never reported as the
	// product's identifier.
	MatchAlso []string `yaml:"match_also,omitempty"`
	// Editions lists the edition and build words, as vulnerability records
	// spell them, that are true of every service the row identifies: for
	// example "node.js" for a package that only runs there. A value may
	// instead be one capture-group reference from Product, such as "$2",
	// when the service states its edition in its name.
	Editions []string `yaml:"editions,omitempty"`
	// Family names, on an operating system row, the family of systems the
	// row belongs to, for example "linux" for a distribution. Systems of
	// different families cannot be one and the same host, which is what
	// lets a stated system rule another out. A row without it is a family
	// of its own.
	Family string `yaml:"family,omitempty"`
	// None gives the reason the row has no identifier.
	None string `yaml:"none,omitempty"`
	// Note is free text for the reader.
	Note string `yaml:"note,omitempty"`
}

// Entry is one row of the table, ready to use.
type Entry struct {
	// Name is the product or operating system name the row is filed under.
	Name string
	// IDs are the row's identifiers as the dictionary files them today,
	// the one with the newest releases first. They are what a scan
	// reports.
	IDs []ID
	// MatchIDs are every identifier vulnerability records are filed
	// under: IDs, then older spellings that records still use. They are
	// what a vulnerability lookup searches.
	MatchIDs []ID
	// Editions are the edition and build words known to be true of the
	// service, as vulnerability records spell them. A record that is
	// limited to an edition or build is applied only when its limit is
	// listed here. On an Entry returned by Table.Product, a reference to
	// the product name has been replaced by what the name said.
	Editions []string
	// Family is the family of systems an operating system row belongs to:
	// the word the row gives, or else the row's own first identifier, so
	// that a system with no stated family is a family of its own. It is
	// empty on a product row and on a row with no identifier.
	Family string
	// None is the reason the row has no identifier; it is empty when IDs
	// is not.
	None string
	// Note is the row's free text.
	Note string
}

// Table is the loaded db/cpe.yaml.
type Table struct {
	// Dictionary records where the names were checked.
	Dictionary Dictionary
	// products and systems hold the rows in file order.
	products []Entry
	systems  []Entry
	// productByName and systemByName index the rows by lower-case name.
	productByName map[string]int
	systemByName  map[string]int
	// systemByID gives, for an operating system identifier
	// ("part:vendor:product"), the first row that carries it.
	systemByID map[string]int
	// templates are the product rows whose name carries a capture-group
	// reference, compiled to a pattern.
	templates []template
}

// Default returns the table compiled into the binary.
func Default() (*Table, error) {
	return Load(db.Files)
}

// ConvertedFileName is the file of the product identifiers of the
// fingerprints converted from third-party collections. Its rows are read
// after FileName's; a product FileName lists is never repeated in it.
const ConvertedFileName = fingerprint.ConvertedIdentifierFile

// Load reads FileName from the root of fsys, for example a directory given
// in place of the built-in database, and ConvertedFileName beside it when
// the folder has one.
func Load(fsys fs.FS) (*Table, error) {
	raw, err := fs.ReadFile(fsys, FileName)
	if err != nil {
		return nil, fmt.Errorf("product identifier table: %w", err)
	}
	t, err := ParseTable(raw)
	if err != nil {
		return nil, err
	}
	converted, err := fs.ReadFile(fsys, ConvertedFileName)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, fmt.Errorf("product identifier table: %w", err)
	}
	if err := t.addConverted(converted); err != nil {
		return nil, err
	}
	return t, nil
}

// addConverted reads the rows of ConvertedFileName into t. The file has
// product rows only, each for a product t does not already list.
func (t *Table) addConverted(raw []byte) error {
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("%s: %w", ConvertedFileName, err)
	}
	var errs []error
	if f.Dictionary.URL == "" || f.Dictionary.Checked == "" {
		errs = append(errs, errors.New("dictionary needs a url and the date it was checked"))
	}
	if len(f.OperatingSystems) > 0 {
		errs = append(errs, errors.New("operating systems are listed in "+FileName+" only"))
	}
	for _, l := range f.Products {
		errs = append(errs, t.addProduct(l))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%s: %w", ConvertedFileName, err)
	}
	return nil
}

// ParseTable validates the table's text and returns it. Every problem found
// is reported, not only the first.
func ParseTable(raw []byte) (*Table, error) {
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	t := &Table{Dictionary: f.Dictionary, productByName: map[string]int{}, systemByName: map[string]int{},
		systemByID: map[string]int{}}
	var errs []error
	if f.Dictionary.URL == "" || f.Dictionary.Checked == "" {
		errs = append(errs, errors.New("dictionary needs a url and the date it was checked"))
	}
	for _, l := range f.Products {
		errs = append(errs, t.addProduct(l))
	}
	for _, l := range f.OperatingSystems {
		errs = append(errs, t.addSystem(l))
	}
	if len(t.products) == 0 {
		errs = append(errs, errors.New("no products"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return t, nil
}

// addProduct validates one product row and files it.
func (t *Table) addProduct(l line) error {
	if l.Product == "" || l.OS != "" {
		return fmt.Errorf("a products row needs product and no os (got product %q, os %q)", l.Product, l.OS)
	}
	if l.Family != "" {
		return fmt.Errorf("product %q has a family; only an operating_systems row takes one", l.Product)
	}
	entry, err := l.entry(l.Product, PartApplication)
	if err != nil {
		return err
	}
	key := strings.ToLower(l.Product)
	if _, dup := t.productByName[key]; dup {
		return fmt.Errorf("product %q is listed twice", l.Product)
	}
	index := len(t.products)
	t.products = append(t.products, entry)
	t.productByName[key] = index
	if !templateRef.MatchString(l.Product) {
		return nil
	}
	tpl := newTemplate(l.Product, index)
	if tpl.pattern == nil && len(entry.IDs) > 0 {
		return fmt.Errorf("product %q is free text from the service and cannot carry an identifier; give it none", l.Product)
	}
	t.templates = append(t.templates, tpl)
	return nil
}

// addSystem validates one operating system row and files it.
func (t *Table) addSystem(l line) error {
	if l.OS == "" || l.Product != "" {
		return fmt.Errorf("an operating_systems row needs os and no product (got os %q, product %q)", l.OS, l.Product)
	}
	entry, err := l.entry(l.OS, PartOS)
	if err != nil {
		return err
	}
	if entry.Family, err = l.family(entry); err != nil {
		return err
	}
	key := strings.ToLower(l.OS)
	if _, dup := t.systemByName[key]; dup {
		return fmt.Errorf("operating system %q is listed twice", l.OS)
	}
	index := len(t.systems)
	t.systemByName[key] = index
	t.systems = append(t.systems, entry)
	for _, id := range entry.IDs {
		key := id.String()
		first, seen := t.systemByID[key]
		if !seen {
			t.systemByID[key] = index
			continue
		}
		if t.systems[first].Family != entry.Family {
			return fmt.Errorf("operating systems %q and %q share %s and must share a family", t.systems[first].Name, l.OS, key)
		}
	}
	return nil
}

// family returns the family of an operating system row: the word the row
// gives or, when it gives none, the row's own first identifier. A row with
// no identifier has no family and may not state one.
func (l line) family(entry Entry) (string, error) {
	switch {
	case len(entry.IDs) == 0 && l.Family != "":
		return "", fmt.Errorf("%q has a family but no cpe", l.OS)
	case len(entry.IDs) == 0:
		return "", nil
	case l.Family == "":
		return entry.IDs[0].String(), nil
	case !IsEditionWord(l.Family):
		return "", fmt.Errorf("%q: family %q must be one lower-case word", l.OS, l.Family)
	}
	return l.Family, nil
}

// entry checks a row's mapping and converts it. wantPart is the part every
// identifier in the row must have.
func (l line) entry(name, wantPart string) (Entry, error) {
	hasIDs, hasNone := len(l.CPE) > 0, strings.TrimSpace(l.None) != ""
	if hasIDs == hasNone {
		return Entry{}, fmt.Errorf("%q needs either cpe or none with the reason, not both and not neither", name)
	}
	if !hasIDs && len(l.MatchAlso) > 0 {
		return Entry{}, fmt.Errorf("%q has match_also but no cpe", name)
	}
	if !hasIDs && len(l.Editions) > 0 {
		return Entry{}, fmt.Errorf("%q has editions but no cpe", name)
	}
	if err := checkEditions(name, l.Editions); err != nil {
		return Entry{}, err
	}
	entry := Entry{Name: name, Editions: l.Editions, None: strings.TrimSpace(l.None), Note: l.Note}
	var err error
	if entry.IDs, err = parseIDs(name, l.CPE, wantPart, nil); err != nil {
		return Entry{}, err
	}
	older, err := parseIDs(name, l.MatchAlso, wantPart, entry.IDs)
	if err != nil {
		return Entry{}, err
	}
	entry.MatchIDs = append(append([]ID(nil), entry.IDs...), older...)
	return entry, nil
}

// parseIDs reads a row's identifier list. Every identifier must have the
// part wantPart and appear once, in this list and in taken.
func parseIDs(name string, raw []string, wantPart string, taken []ID) ([]ID, error) {
	var ids []ID
	for _, text := range raw {
		id, err := ParseID(text)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		if id.Part != wantPart {
			return nil, fmt.Errorf("%q: %s must have part %q", name, text, wantPart)
		}
		if slices.Contains(ids, id) || slices.Contains(taken, id) {
			return nil, fmt.Errorf("%q: %s is listed twice", name, text)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// HasProductLine reports whether the table has a row filed under exactly
// this product value, as a db/*.yaml file writes it. The coverage test uses
// it so that a new fingerprint cannot be added without a row here.
func (t *Table) HasProductLine(product string) bool {
	i, ok := t.productByName[strings.ToLower(product)]
	return ok && t.products[i].Name == product
}

// Product finds the row for a product name as a scan reports it. The
// second result is false when the table has no row for the name.
func (t *Table) Product(name string) (Entry, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Entry{}, false
	}
	if i, ok := t.productByName[strings.ToLower(name)]; ok && !templateRef.MatchString(t.products[i].Name) {
		return t.products[i], true
	}
	for _, tpl := range t.templates {
		if captured, ok := tpl.match(name); ok {
			entry := t.products[tpl.index]
			entry.Editions = expandEditions(entry.Editions, captured)
			return entry, true
		}
	}
	return Entry{}, false
}

// OS finds the row for an operating system name as a service states it. A
// name that ends in a release number, such as "Debian 12", and has no row of
// its own is looked up without the number: the table files a distribution
// once for all its releases.
func (t *Table) OS(name string) (Entry, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	i, ok := t.systemByName[key]
	if !ok {
		i, ok = t.systemByName[withoutRelease(key)]
	}
	if !ok {
		return Entry{}, false
	}
	return t.systems[i], true
}

// SystemName returns the name a scan reports an operating system under,
// given its identifier ("part:vendor:product"): the name of the first row
// that carries the identifier. It is also the name "vuln lookup -os" takes.
// The second result is false when no row carries the identifier.
func (t *Table) SystemName(id string) (string, bool) {
	i, ok := t.systemByID[id]
	if !ok {
		return "", false
	}
	return t.systems[i].Name, true
}

// SystemFamily returns the family of the operating system with this
// identifier ("part:vendor:product"); see Entry.Family. Two systems of
// different families cannot be the same host. The second result is false
// when no row carries the identifier, so nothing is known of its family.
func (t *Table) SystemFamily(id string) (string, bool) {
	i, ok := t.systemByID[id]
	if !ok {
		return "", false
	}
	return t.systems[i].Family, true
}

// releaseCharacters are what a release number is written with.
const releaseCharacters = "0123456789."

// withoutRelease drops a release number from the end of an operating system
// name: "debian 12" becomes "debian". A name that is nothing but a number,
// or has none at its end, is returned as it is.
func withoutRelease(name string) string {
	trimmed := strings.TrimRight(name, releaseCharacters)
	if trimmed == name || !strings.HasSuffix(trimmed, " ") {
		return name
	}
	return strings.TrimSpace(trimmed)
}

// Names returns the CPE 2.3 names for a product and the version a service
// stated, the current identifier first. It returns nil when the product has
// no identifier. An empty version gives names that cover every version.
func (t *Table) Names(product, version string) []string {
	entry, ok := t.Product(product)
	if !ok || len(entry.IDs) == 0 {
		return nil
	}
	names := make([]string, 0, len(entry.IDs))
	for _, id := range entry.IDs {
		names = append(names, ForRelease(id, version).String())
	}
	return names
}

// OSNames returns the CPE 2.3 names for an operating system name, without a
// version, or nil when it has no identifier.
func (t *Table) OSNames(name string) []string {
	entry, ok := t.OS(name)
	if !ok || len(entry.IDs) == 0 {
		return nil
	}
	names := make([]string, 0, len(entry.IDs))
	for _, id := range entry.IDs {
		names = append(names, NewName(id, "", "").String())
	}
	return names
}

// ProductIDs returns every identifier vulnerability records for the
// table's products are filed under, once each, in file order. It is the
// list the vulnerability index is built for.
func (t *Table) ProductIDs() []ID {
	seen := map[ID]bool{}
	var ids []ID
	for _, entry := range t.products {
		for _, id := range entry.MatchIDs {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// Products returns the product rows in file order.
func (t *Table) Products() []Entry { return t.products }

// OperatingSystems returns the operating system rows in file order.
func (t *Table) OperatingSystems() []Entry { return t.systems }
