package cpe

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
)

// defaultTable loads the table compiled into the binary.
func defaultTable(t *testing.T) *Table {
	t.Helper()
	table, err := Default()
	if err != nil {
		t.Fatalf("db/%s is invalid:\n%v", FileName, err)
	}
	return table
}

// TestEveryDatabaseProductHasALine fails when a fingerprint reports a
// product that db/cpe.yaml has no row for. Every product needs either its
// identifiers or "none" with the reason, so that no product is left without
// a decision.
func TestEveryDatabaseProductHasALine(t *testing.T) {
	table := defaultTable(t)
	fingerprints, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, entry := range fingerprints.Entries() {
		if seen[entry.Product] {
			continue
		}
		seen[entry.Product] = true
		if !table.HasProductLine(entry.Product) {
			t.Errorf("fingerprint %s reports product %q, which db/%s has no row for.\n"+
				"Add a row under products with exactly that product value and either\n"+
				"  cpe: [a:<vendor>:<product>]   spelt as the official CPE dictionary spells it, or\n"+
				"  none: <the reason it has no identifier>\n"+
				"See docs/VULNERABILITIES.md, \"Adding a product\".", entry.ID, entry.Product, FileName)
		}
	}
	if len(seen) == 0 {
		t.Fatal("the fingerprint database reports no products")
	}
}

// TestNoLineIsLeftOver fails when db/cpe.yaml keeps a product row that no
// fingerprint reports any more, so the table does not gather dead rows.
func TestNoLineIsLeftOver(t *testing.T) {
	table := defaultTable(t)
	fingerprints, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	reported := map[string]bool{}
	for _, entry := range fingerprints.Entries() {
		reported[entry.Product] = true
	}
	for _, row := range table.Products() {
		if !reported[row.Name] {
			t.Errorf("db/%s has a row for product %q, which no fingerprint reports", FileName, row.Name)
		}
	}
}

// storedObservation is the part of a collector observation this test
// reads: the answers a real service gave.
type storedObservation struct {
	Answers []struct {
		Probe string `yaml:"probe"`
		Data  string `yaml:"data"`
	} `yaml:"answers"`
}

// TestEveryObservedIdentificationResolves replays every stored observation
// through the fingerprint matcher and checks that each product and each
// operating system it reports is found in the table. This proves the rows
// with capture-group references against real answers, and catches an
// operating system name the table does not know.
func TestEveryObservedIdentificationResolves(t *testing.T) {
	table := defaultTable(t)
	fingerprints, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "db", "observations", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no observations found: %v", err)
	}
	products, systems := map[string]bool{}, map[string]bool{}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var observation storedObservation
		if err := yaml.Unmarshal(raw, &observation); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, a := range observation.Answers {
			data, err := output.Unquote(a.Data)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			match, ok := fingerprints.Match(a.Probe, data)
			if !ok {
				continue
			}
			if match.OS != "" {
				systems[match.OS] = true
			}
			// A generic entry that quotes the service's own words is free
			// text and has no row by design.
			if !match.Generic || table.HasProductLine(match.Product) {
				products[match.Product] = true
			}
		}
	}
	for product := range products {
		if _, ok := table.Product(product); !ok {
			t.Errorf("observed product %q is not found in db/%s", product, FileName)
		}
	}
	for system := range systems {
		if _, ok := table.OS(system); !ok {
			t.Errorf("observed operating system %q has no row under operating_systems in db/%s", system, FileName)
		}
	}
	if len(products) < 20 || len(systems) == 0 {
		t.Errorf("replay found only %d products and %d operating systems; the test is not reading the observations", len(products), len(systems))
	}
}

// TestDefaultTableNames checks names the table builds for products the lab
// comparison reported.
func TestDefaultTableNames(t *testing.T) {
	table := defaultTable(t)
	cases := []struct {
		product, version string
		want             string
	}{
		{"OpenSSH", "9.6p1", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"},
		{"Apache httpd", "2.4.69", "cpe:2.3:a:apache:http_server:2.4.69:*:*:*:*:*:*:*"},
		{"MariaDB", "10.11.20", "cpe:2.3:a:mariadb:mariadb:10.11.20:*:*:*:*:*:*:*"},
		{"Neo4j (community edition)", "5.26.35", "cpe:2.3:a:neo4j:neo4j:5.26.35:*:*:*:*:*:*:*"},
		{"openssh", "9.6", "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"},
	}
	for _, c := range cases {
		names := table.Names(c.product, c.version)
		if len(names) == 0 || names[0] != c.want {
			t.Errorf("Names(%q, %q) = %v, want first %s", c.product, c.version, names, c.want)
		}
	}
	for _, product := range []string{"HTTP server", "TLS endpoint", "VNC server (RFB 003.008)", "SMB server (dialect 3.1.1)", "Redis or Valkey", "Some-Unknown-Server/1.0", "$1", ""} {
		if names := table.Names(product, "1.0"); names != nil {
			t.Errorf("Names(%q) = %v, want none", product, names)
		}
	}
	if got := table.OSNames("Debian"); !slices.Equal(got, []string{"cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"}) {
		t.Errorf("OSNames(Debian) = %v", got)
	}
	if got := table.OSNames("Unix"); got != nil {
		t.Errorf("OSNames(Unix) = %v, want none: it is a family, not a product", got)
	}
}

// TestDefaultTableIsConsistent checks every row: a reason where there is no
// identifier, application identifiers for products and operating system
// identifiers for systems.
func TestDefaultTableIsConsistent(t *testing.T) {
	table := defaultTable(t)
	if table.Dictionary.URL == "" || table.Dictionary.Checked == "" {
		t.Errorf("dictionary = %+v", table.Dictionary)
	}
	for _, row := range append(table.Products(), table.OperatingSystems()...) {
		if (len(row.IDs) == 0) == (row.None == "") {
			t.Errorf("row %q must have identifiers or a reason, and not both", row.Name)
		}
		if len(row.MatchIDs) < len(row.IDs) || !slices.Equal(row.MatchIDs[:len(row.IDs)], row.IDs) {
			t.Errorf("row %q: the identifiers searched must start with the ones reported", row.Name)
		}
	}
	ids := table.ProductIDs()
	if len(ids) < 30 {
		t.Errorf("only %d product identifiers to index", len(ids))
	}
	for i, id := range ids {
		if id.Part != PartApplication {
			t.Errorf("%s: a product identifier must be an application", id)
		}
		if slices.Contains(ids[:i], id) {
			t.Errorf("%s is listed twice", id)
		}
	}
}

// TestParseTableRefusesMistakes checks the mistakes a new row could make.
func TestParseTableRefusesMistakes(t *testing.T) {
	const head = "dictionary:\n  url: https://example.org\n  checked: \"2099-01-02\"\n"
	cases := map[string]string{
		"neither cpe nor none":   head + "products:\n  - product: Thing\n",
		"both cpe and none":      head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n    none: reason\n",
		"listed twice":           head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n  - product: thing\n    cpe: [a:x:z]\n",
		"malformed identifier":   head + "products:\n  - product: Thing\n    cpe: [x:y]\n",
		"upper case identifier":  head + "products:\n  - product: Thing\n    cpe: [a:Vendor:thing]\n",
		"system as a product":    head + "products:\n  - product: Thing\n    cpe: [o:x:y]\n",
		"application as system":  head + "products:\n  - product: Thing\n    cpe: [a:x:y]\noperating_systems:\n  - os: Linux\n    cpe: [a:x:y]\n",
		"free text with cpe":     head + "products:\n  - product: $1\n    cpe: [a:x:y]\n",
		"unknown field":          head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n    vendor: x\n",
		"no products":            head + "operating_systems:\n  - os: Linux\n    cpe: [o:x:y]\n",
		"no dictionary":          "products:\n  - product: Thing\n    cpe: [a:x:y]\n",
		"identifier twice":       head + "products:\n  - product: Thing\n    cpe: [a:x:y, a:x:y]\n",
		"older spelling twice":   head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n    match_also: [a:x:y]\n",
		"older spelling, no cpe": head + "products:\n  - product: Thing\n    none: reason\n    match_also: [a:x:y]\n",
		"product row with os":    head + "products:\n  - product: Thing\n    os: Linux\n    cpe: [a:x:y]\n",
		"editions without cpe":   head + "products:\n  - product: Thing\n    none: reason\n    editions: [enterprise]\n",
		"edition not a word":     head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n    editions: [Enterprise Edition]\n",
		"edition reference gone": head + "products:\n  - product: Thing ($2 edition)\n    cpe: [a:x:y]\n    editions: [$3]\n",
		"reference on plain row": head + "products:\n  - product: Thing\n    cpe: [a:x:y]\n    editions: [$1]\n",
		"not yaml":               "{{{",
	}
	for name, text := range cases {
		if _, err := ParseTable([]byte(text)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestTemplatesAndOlderSpellings checks a row with a capture-group
// reference and a row with spellings that are searched but not reported.
func TestTemplatesAndOlderSpellings(t *testing.T) {
	const text = `
dictionary:
  url: https://example.org
  checked: "2099-01-02"
products:
  - product: Thing ($2 edition)
    cpe: [a:x:thing]
  - product: $1
    none: Free text from the service.
  - product: Renamed
    cpe: [a:new:renamed]
    match_also: [a:old:renamed]
`
	table, err := ParseTable([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Names("Thing (community edition)", "1.2"); !slices.Equal(got, []string{"cpe:2.3:a:x:thing:1.2:*:*:*:*:*:*:*"}) {
		t.Errorf("template row: %v", got)
	}
	if !table.HasProductLine("Thing ($2 edition)") || !table.HasProductLine("$1") || table.HasProductLine("Thing (community edition)") {
		t.Error("HasProductLine must match the database's own spelling only")
	}
	if _, ok := table.Product("anything at all"); ok {
		t.Error("a free-text row must not match every product")
	}
	renamed, _ := table.Product("Renamed")
	if len(renamed.IDs) != 1 || len(renamed.MatchIDs) != 2 || renamed.MatchIDs[1].Vendor != "old" {
		t.Errorf("older spelling row: %+v", renamed)
	}
	if got := table.Names("Renamed", "1.0"); len(got) != 1 || !strings.Contains(got[0], ":new:") {
		t.Errorf("only today's spelling is reported: %v", got)
	}
	if got := table.ProductIDs(); len(got) != 3 {
		t.Errorf("ProductIDs = %v, want the three searched identifiers", got)
	}
}

// TestEditions checks the edition words a row declares: fixed words, and a
// word read from the product name a service states.
func TestEditions(t *testing.T) {
	const text = `
dictionary:
  url: https://example.org
  checked: "2099-01-02"
products:
  - product: Thing ($2 edition)
    cpe: [a:x:thing]
    editions: [$2, on_runtime]
  - product: Package
    cpe: [a:x:package]
    editions: [runtime.js]
  - product: Plain
    cpe: [a:x:plain]
`
	table, err := ParseTable([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		product string
		want    []string
	}{
		{"Thing (Enterprise edition)", []string{"enterprise", "on_runtime"}},
		{"Thing (community edition)", []string{"community", "on_runtime"}},
		// The name is the service's own text: a captured value that is not
		// a plain word is dropped, never passed on.
		{"Thing (a b:c* edition)", []string{"on_runtime"}},
		{"Package", []string{"runtime.js"}},
		{"Plain", nil},
	}
	for _, c := range cases {
		entry, ok := table.Product(c.product)
		if !ok {
			t.Errorf("Product(%q) not found", c.product)
			continue
		}
		if !slices.Equal(entry.Editions, c.want) {
			t.Errorf("Product(%q).Editions = %v, want %v", c.product, entry.Editions, c.want)
		}
	}
	// Expanding one name must not change the row for the next.
	if row := table.Products()[0]; !slices.Equal(row.Editions, []string{"$2", "on_runtime"}) {
		t.Errorf("the row itself was changed: %v", row.Editions)
	}
}

// TestDefaultTableEditions checks the editions the built-in table declares
// against the names a scan reports.
func TestDefaultTableEditions(t *testing.T) {
	table := defaultTable(t)
	cases := map[string][]string{
		"Neo4j (community edition)":  {"community"},
		"Neo4j (enterprise edition)": {"enterprise"},
		"Neo4j":                      nil,
		"Express":                    {"node.js"},
		"nginx":                      {"open_source"},
		"Grafana":                    nil,
	}
	for product, want := range cases {
		entry, ok := table.Product(product)
		if !ok || !slices.Equal(entry.Editions, want) {
			t.Errorf("Product(%q).Editions = %v (found %v), want %v", product, entry.Editions, ok, want)
		}
	}
}

// TestLoadFromADirectory checks reading the table from a database folder
// given in place of the built-in one.
func TestLoadFromADirectory(t *testing.T) {
	fsys := fstest.MapFS{FileName: {Data: []byte("dictionary:\n  url: https://example.org\n  checked: \"2099-01-02\"\nproducts:\n  - product: Thing\n    cpe: [a:x:y]\n")}}
	table, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Names("Thing", ""); len(got) != 1 {
		t.Errorf("Names = %v", got)
	}
	if _, err := Load(fstest.MapFS{}); err == nil {
		t.Error("a folder with no table must be an error")
	}
}
