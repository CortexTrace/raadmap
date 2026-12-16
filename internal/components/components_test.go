package components

import (
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// Products of the built-in table the tests ask about.
var (
	idOpenSSH = cpe.ID{Part: cpe.PartApplication, Vendor: "openbsd", Product: "openssh"}
	idHTTPD   = cpe.ID{Part: cpe.PartApplication, Vendor: "apache", Product: "http_server"}
	idNginx   = cpe.ID{Part: cpe.PartApplication, Vendor: "f5", Product: "nginx"}
	idExample = cpe.ID{Part: cpe.PartApplication, Vendor: "example", Product: "server"}
)

// defaultTable loads the table compiled into the binary.
func defaultTable(t *testing.T) *Table {
	t.Helper()
	table, err := Default()
	if err != nil {
		t.Fatalf("the built-in components table does not load: %v", err)
	}
	return table
}

// builtInRow returns one product of the built-in table.
func builtInRow(t *testing.T, id cpe.ID) *Product {
	t.Helper()
	product, ok := defaultTable(t).Product(id)
	if !ok {
		t.Fatalf("the built-in table has no row for %s", id)
	}
	return product
}

// builtInRows is how many products the built-in table must cover at least:
// OpenSSH, the Apache HTTP Server and nginx.
const builtInRows = 3

// TestBuiltInTableCoversItsProducts checks that the table loads and has the
// rows the scope of a vulnerability is read from.
func TestBuiltInTableCoversItsProducts(t *testing.T) {
	table := defaultTable(t)
	if table.Len() < builtInRows {
		t.Fatalf("the table has %d rows, want OpenSSH, the Apache HTTP Server and nginx at least", table.Len())
	}
	wantKinds := map[cpe.ID]map[string]string{
		idOpenSSH: {"sshd": kindServer, "sftp-server": kindServer, "sshd-session": kindServer, "ssh": kindClient,
			"scp": kindClient, "sftp": kindClient, "ssh-keygen": kindClient},
		// A "Base" module is beside the core; an "Extension" one is
		// optional; an "Experimental" or "Deprecated" one is of unstated
		// default; the two-letter benchmarking program is not listed.
		idHTTPD: {"httpd": kindServer, "core": kindCore, "mod_status": kindCore, "mod_alias": kindCore,
			"mod_authz_default": kindCore, "mod_http2": kindModules, "mod_proxy": kindModules,
			"mod_rewrite": kindModules, "mod_ssl": kindModules, "mod_mem_cache": kindModules,
			"mod_md": kindUnstated, "mod_sed": kindUnstated, "mod_example": kindUnstated,
			"mod_proxy_wstunnel": kindUnstated, "mod_imagemap": kindUnstated, "ab": ""},
		idNginx: {"ngx_core_module": kindCore, "ngx_http_core_module": kindCore, "ngx_http_rewrite_module": kindCore,
			"ngx_http_mp4_module": kindModules, "ngx_http_dav_module": kindModules, "ngx_mail_core_module": kindModules},
	}
	for id, kinds := range wantKinds {
		product := builtInRow(t, id)
		for name, want := range kinds {
			if got := product.kindOf[name]; got != want {
				t.Errorf("%s: %q is filed under %q, want %q", id, name, got, want)
			}
		}
	}
}

// TestEveryRowIsAProductOfTheIdentifierTable keeps the two tables in step: a
// row whose identifier db/cpe.yaml does not have could never be reached,
// because vulnerabilities are looked up by those identifiers.
func TestEveryRowIsAProductOfTheIdentifierTable(t *testing.T) {
	identifiers, err := cpe.Default()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, id := range identifiers.ProductIDs() {
		known[id.Vendor+":"+id.Product] = true
	}
	for id := range defaultTable(t).products {
		if !known[id] {
			t.Errorf("db/components.yaml has a row for %q, which db/cpe.yaml does not list", id)
		}
	}
}

// TestProductOnNilAndUnknown checks the two ways a product has no row.
func TestProductOnNilAndUnknown(t *testing.T) {
	var none *Table
	if product, ok := none.Product(idOpenSSH); ok || product != nil || none.Len() != 0 {
		t.Errorf("a nil table must have no rows, got %v", product)
	}
	other := cpe.ID{Part: cpe.PartApplication, Vendor: "example", Product: "nothing"}
	if _, ok := defaultTable(t).Product(other); ok {
		t.Errorf("a product with no row must not be found")
	}
	var missing *Product
	if scope := missing.Scope("ssh in an example suite frees memory twice."); scope != "" {
		t.Errorf("a product with no row must give no scope, got %q", scope)
	}
}

// validTable is a small table that loads; the refusal cases below each
// change one thing in it.
const validTable = `
products:
  - id: example:server
    name: Example Server
    server:
      - names: [exampled]
        source: https://example.org/programs
        read: "2099-01-02"
    client:
      - names: [example]
        source: https://example.org/programs
        read: "2099-01-02"
    modules:
      - names: [mod_one, mod_two]
        source: https://example.org/modules
        read: "2099-01-02"
    unstated:
      - names: [mod_trial]
        source: https://example.org/modules/trial
        read: "2099-01-02"
    shows:
      - feature: tls
        modules: [mod_one]
        source: https://example.org/modules/mod_one
        read: "2099-01-02"
      - feature: http2
        modules: [mod_two]
        source: https://example.org/modules/mod_two
        read: "2099-01-02"
`

// TestParseRefusesBrokenTables checks that each mistake a row can hold is
// reported, so a wrong table stops a run instead of silently giving no
// scope or a wrong one.
func TestParseRefusesBrokenTables(t *testing.T) {
	if _, err := Parse([]byte(validTable)); err != nil {
		t.Fatalf("the valid table must load: %v", err)
	}
	cases := []struct {
		name, old, new, want string
	}{
		{"an identifier with a part", "id: example:server", "id: a:example:server", "vendor:product"},
		{"an identifier in capitals", "id: example:server", "id: Example:Server", "vendor:product"},
		{"no name", "name: Example Server", `name: ""`, "needs a name"},
		{"no source", "source: https://example.org/modules", `source: ""`, "no source"},
		{"no date", `read: "2099-01-02"`, `read: "yesterday"`, "YYYY-MM-DD"},
		{"no names", "names: [exampled]", "names: []", "no names"},
		{"a name filed twice", "names: [example]", "names: [exampled]", "listed twice"},
		{"a name of two words", "names: [mod_one, mod_two]", `names: ["mod one"]`, "letters, digits"},
		{"a name that ends in a hyphen", "names: [mod_one, mod_two]", "names: [mod-]", "letters, digits"},
		{"an unknown field", "name: Example Server", "name: Example Server\n    plugins: []", "plugins"},
		{"a client name of two letters", "names: [example]", "names: [ex]", "shorter than 3"},
		{"a client name that is an ordinary word", "names: [example]", "names: [host]", "ordinary English word"},
		{"an ordinary word in capitals", "names: [example]", "names: [Host]", "ordinary English word"},
		{"a module name that is an ordinary word", "names: [mod_one, mod_two]", "names: [proxy]", "ordinary English word"},
		{"a reason for a name the list lacks", "names: [example]", "names: [example]\n        safe: {other: \"never a word\"}", "not a name of the list"},
		{"an empty reason", "names: [example]", "names: [host]\n        safe: {host: \" \"}", "has no reason"},
		{"a feature no record shows", "feature: tls", "feature: gopher", "not a feature a scan can observe"},
		{"a feature listed twice", "feature: http2", "feature: tls", "listed twice"},
		{"a feature for a name that is not a module", "modules: [mod_one]", "modules: [exampled]", "not listed under modules"},
		{"a feature for a module of unstated default", "modules: [mod_one]", "modules: [mod_trial]", "not listed under modules"},
		{"a module filed as optional and as unstated", "names: [mod_trial]", "names: [mod_one]", "listed twice"},
		{"an unstated list with no source", "source: https://example.org/modules/trial", `source: ""`, "no source"},
		{"a feature with no module", "modules: [mod_one]", "modules: []", "names no module"},
		{"a feature with no source", "source: https://example.org/modules/mod_one", `source: ""`, "no source"},
		{"no products", validTable, "products: []", "no products"},
	}
	for _, c := range cases {
		text := strings.Replace(validTable, c.old, c.new, 1)
		if text == validTable {
			t.Fatalf("%s: the case changes nothing", c.name)
		}
		_, err := Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want one that mentions %q", c.name, err, c.want)
		}
	}
	twice := validTable + strings.TrimPrefix(validTable, "\nproducts:")
	if _, err := Parse([]byte(twice)); err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Errorf("a product with two rows: error = %v", err)
	}
	empty := "products:\n  - id: example:server\n    name: Example Server\n"
	if _, err := Parse([]byte(empty)); err == nil || !strings.Contains(err.Error(), "no component") {
		t.Errorf("a row with no lists: error = %v", err)
	}
}

// TestScopeConstantsAreWhatTheTableProduces ties the scope a product gives
// to the values the output package names.
func TestScopeConstantsAreWhatTheTableProduces(t *testing.T) {
	table, err := Parse([]byte(validTable))
	if err != nil {
		t.Fatal(err)
	}
	product, _ := table.Product(idExample)
	if got := product.Scope("example before 2.0 trusts any host."); got != output.ScopeClient {
		t.Errorf("client scope = %q, want %q", got, output.ScopeClient)
	}
	got := product.Scope("mod_two and mod_one before 2.0 read past a buffer; mod_two again.")
	if want := output.ScopeModulePrefix + "mod_two" + output.ScopeModuleSeparator + "mod_one"; got != want {
		t.Errorf("module scope = %q, want %q (in the order named, once each)", got, want)
	}
	if kind := output.ScopeKind(got); kind != output.ScopeKindModule {
		t.Errorf("ScopeKind(%q) = %d, want the module kind", got, kind)
	}
}
