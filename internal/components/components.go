// Package components knows which parts a product is made of: the programs
// that serve, the programs a person runs, the parts every installation has,
// the modules a server may or may not load, and the modules its project
// says neither of. The vulnerability matcher uses it to read, from a
// vulnerability's own published description, whether the fault is placed in
// the service that answered on a port or somewhere else in the product (see
// Product.Scope).
//
// The names come from db/components.yaml. Every list in that file records
// the page of the project's own documentation it was read from and the
// date. A product with no row there is never given a scope.
package components

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/fingerprint"
)

// FileName is the table's file name inside the database folder. The
// fingerprint loader skips the file of this name.
const FileName = fingerprint.ComponentsFile

// readDateLayout is how a group writes the date its source was read.
const readDateLayout = "2006-01-02"

// Kinds of component, as db/components.yaml names its lists.
const (
	kindServer  = "server"
	kindClient  = "client"
	kindCore    = "core"
	kindModules = "modules"
	// kindUnstated holds the modules of a server whose project
	// documentation does not say whether they are compiled in or loaded by
	// default. Nothing is claimed of them either way: such a module gives
	// no scope, and a description that names one beside an optional module
	// is not given that module's scope (see Product.Scope).
	kindUnstated = "unstated"
)

// file is the layout of db/components.yaml.
type file struct {
	// Products holds one row per product.
	Products []row `yaml:"products"`
}

// row is one product of the table.
type row struct {
	// ID is the product identifier without its part: "vendor:product", spelt
	// as db/cpe.yaml spells it.
	ID string `yaml:"id"`
	// Name is the product's name, for the reader of the file.
	Name string `yaml:"name"`
	// Server lists the programs that serve: the service a scan finds on a
	// port, and what it starts.
	Server []group `yaml:"server,omitempty"`
	// Client lists the programs a person runs: the product's clients and
	// its tools.
	Client []group `yaml:"client,omitempty"`
	// Core lists the named parts every installation of the server has.
	Core []group `yaml:"core,omitempty"`
	// Modules lists the modules a server may or may not load: those the
	// project's own documentation says are not compiled in or loaded by
	// default.
	Modules []group `yaml:"modules,omitempty"`
	// Unstated lists the modules the project's own documentation says
	// neither of: not that they are there by default, and not that they
	// are left out.
	Unstated []group `yaml:"unstated,omitempty"`
	// Shows lists what a scan can see of a module at work on a port.
	Shows []link `yaml:"shows,omitempty"`
}

// group is one list of names with where it was read.
type group struct {
	// Names are the component names exactly as the source writes them.
	Names []string `yaml:"names"`
	// Source is the page of the project's own documentation the names were
	// read from.
	Source string `yaml:"source"`
	// Read is the date the page was read, YYYY-MM-DD.
	Read string `yaml:"read"`
	// Safe says, for a client or module name that is very short or an
	// ordinary English word, why a chance use of it in a description
	// cannot be read as the program. Without the reason such a name is
	// refused (see checkScopeName).
	Safe map[string]string `yaml:"safe,omitempty"`
}

// link says that a feature a scan can observe on a port shows some of the
// product's modules to be loaded there.
type link struct {
	// Feature is what the scan observed: one of the Feature constants.
	Feature string `yaml:"feature"`
	// Modules are the modules that provide the feature, each listed under
	// the product's modules.
	Modules []string `yaml:"modules"`
	// Source is the page of the project's own documentation that says the
	// modules provide the feature, and Read the date it was read.
	Source string `yaml:"source"`
	Read   string `yaml:"read"`
}

// Product is one row of the table, ready to use.
type Product struct {
	// ID is the row's "vendor:product".
	ID string
	// Name is the product's name.
	Name string
	// kindOf maps every component name of the product to its kind.
	kindOf map[string]string
	// shownBy maps a feature a scan can observe to the modules it shows
	// to be loaded.
	shownBy map[string][]string
}

// Table is the loaded db/components.yaml.
type Table struct {
	// products holds the rows by "vendor:product".
	products map[string]*Product
}

// Default returns the table compiled into the binary.
func Default() (*Table, error) {
	return Load(db.Files)
}

// ForDatabase returns the table a run uses: the one compiled into the
// binary, or the one in a database directory given with -db. A directory
// that holds no such table uses the built-in one. The scan and the lookup
// command both load the table through here.
func ForDatabase(dbDir string) (*Table, error) {
	if dbDir == "" {
		return Default()
	}
	table, err := Load(os.DirFS(dbDir))
	if errors.Is(err, fs.ErrNotExist) {
		return Default()
	}
	return table, err
}

// Load reads FileName from the root of fsys, for example a directory given
// in place of the built-in database.
func Load(fsys fs.FS) (*Table, error) {
	raw, err := fs.ReadFile(fsys, FileName)
	if err != nil {
		return nil, fmt.Errorf("components table: %w", err)
	}
	return Parse(raw)
}

// Parse validates the table's text and returns it. Every problem found is
// reported, not only the first.
func Parse(raw []byte) (*Table, error) {
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	t := &Table{products: map[string]*Product{}}
	var errs []error
	for _, r := range f.Products {
		product, err := r.product()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := t.products[product.ID]; dup {
			errs = append(errs, fmt.Errorf("product %q is listed twice", product.ID))
			continue
		}
		t.products[product.ID] = product
	}
	if len(f.Products) == 0 {
		errs = append(errs, errors.New("no products"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return t, nil
}

// product checks one row and converts it.
func (r row) product() (*Product, error) {
	if _, err := cpe.ParseID(cpe.PartApplication + ":" + r.ID); err != nil {
		return nil, fmt.Errorf("id %q must be vendor:product as db/cpe.yaml spells it: %w", r.ID, err)
	}
	if strings.TrimSpace(r.Name) == "" {
		return nil, fmt.Errorf("%s needs a name", r.ID)
	}
	product := &Product{ID: r.ID, Name: r.Name, kindOf: map[string]string{}, shownBy: map[string][]string{}}
	var errs []error
	for _, kind := range []struct {
		name   string
		groups []group
	}{{kindServer, r.Server}, {kindClient, r.Client}, {kindCore, r.Core}, {kindModules, r.Modules}, {kindUnstated, r.Unstated}} {
		for _, g := range kind.groups {
			errs = append(errs, product.add(kind.name, g))
		}
	}
	if len(product.kindOf) == 0 {
		errs = append(errs, errors.New("no component is listed"))
	}
	for _, l := range r.Shows {
		errs = append(errs, product.addLink(l))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", r.ID, err)
	}
	return product, nil
}

// add files one group's names under a kind, after checking the group says
// where and when it was read, that no name is filed twice and that a name
// which gives a scope is not one a description could use by chance.
func (p *Product) add(kind string, g group) error {
	if err := checkSource(kind+" list", g.Source, g.Read); err != nil {
		return err
	}
	if len(g.Names) == 0 {
		return fmt.Errorf("the %s list from %q has no names", kind, g.Source)
	}
	var errs []error
	for _, name := range g.Names {
		switch previous, dup := p.kindOf[name]; {
		case !isComponentName(name):
			errs = append(errs, fmt.Errorf("%s name %q: use letters, digits, '-' and '_', beginning and ending with a letter or digit", kind, name))
		case dup:
			errs = append(errs, fmt.Errorf("%q is listed twice (under %s and %s)", name, previous, kind))
		default:
			errs = append(errs, checkScopeName(kind, name, g.Safe[name]))
			p.kindOf[name] = kind
		}
	}
	errs = append(errs, checkSafeKeys(kind, g))
	return errors.Join(errs...)
}

// checkSource checks that a list says where it was read and when. what
// names the list in the message.
func checkSource(what, source, read string) error {
	if strings.TrimSpace(source) == "" {
		return fmt.Errorf("a %s has no source", what)
	}
	if _, err := time.Parse(readDateLayout, read); err != nil {
		return fmt.Errorf("the %s from %q needs the date it was read as YYYY-MM-DD, got %q", what, source, read)
	}
	return nil
}

// addLink files one statement that a feature shows modules to be loaded,
// after checking the feature is one a record can show, that each module is
// listed under the product's modules and that the statement has a source.
func (p *Product) addLink(l link) error {
	if !knownFeatures[l.Feature] {
		return fmt.Errorf("shows: %q is not a feature a scan can observe (%s)", l.Feature, strings.Join(featureNames(), ", "))
	}
	if _, dup := p.shownBy[l.Feature]; dup {
		return fmt.Errorf("shows: the feature %q is listed twice", l.Feature)
	}
	if err := checkSource("shows list for "+l.Feature, l.Source, l.Read); err != nil {
		return err
	}
	if len(l.Modules) == 0 {
		return fmt.Errorf("shows: the feature %q names no module", l.Feature)
	}
	var errs []error
	for _, module := range l.Modules {
		if p.kindOf[module] != kindModules {
			errs = append(errs, fmt.Errorf("shows: %q, named for the feature %q, is not listed under modules", module, l.Feature))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	p.shownBy[l.Feature] = l.Modules
	return nil
}

// Product finds the row for a product identifier. It is safe to call on a
// nil table, which has no rows.
func (t *Table) Product(id cpe.ID) (*Product, bool) {
	if t == nil {
		return nil, false
	}
	product, ok := t.products[id.Vendor+":"+id.Product]
	return product, ok
}

// Len returns how many products the table has rows for.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.products)
}
