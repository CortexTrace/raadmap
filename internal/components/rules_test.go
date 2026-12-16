package components

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// TestAShortOrOrdinaryNameNeedsAReason checks the table's own rule in code:
// a client name that is very short or an ordinary word is refused, a reason
// under "safe" accepts it, and a server name is never refused for it,
// because a chance use of a server name only withholds a scope.
func TestAShortOrOrdinaryNameNeedsAReason(t *testing.T) {
	accepted := []struct{ name, old, new string }{
		{"an ordinary word with a reason", "names: [example]",
			"names: [host]\n        safe: {host: \"this product's descriptions never use the word otherwise\"}"},
		{"two letters with a reason", "names: [example]",
			"names: [ex]\n        safe: {ex: \"always written in a code font by the project\"}"},
		{"a two-letter server name", "names: [exampled]", "names: [ed]"},
		{"an ordinary word as a server name", "names: [exampled]", "names: [server]"},
	}
	for _, c := range accepted {
		text := strings.Replace(validTable, c.old, c.new, 1)
		if text == validTable {
			t.Fatalf("%s: the case changes nothing", c.name)
		}
		if _, err := Parse([]byte(text)); err != nil {
			t.Errorf("%s: the table must load, got %v", c.name, err)
		}
	}
}

// TestBuiltInScopeNamesPassTheRule checks every client and module name of
// the built-in table against the rule directly, so a row added with a short
// or ordinary name is caught even if it carries a reason by mistake: the
// built-in table has no such name today.
func TestBuiltInScopeNamesPassTheRule(t *testing.T) {
	for id, product := range defaultTable(t).products {
		for name, kind := range product.kindOf {
			if err := checkScopeName(kind, name, ""); err != nil {
				t.Errorf("%s: %v", id, err)
			}
		}
	}
}

// TestOrdinaryWordListIsTidy keeps the list a person can read and extend:
// lower case, in order, no word twice, and holding the words the rule was
// written for.
func TestOrdinaryWordListIsTidy(t *testing.T) {
	list := strings.Fields(ordinaryWordList)
	if !sort.StringsAreSorted(list) {
		t.Error("the ordinary words are not in alphabetical order")
	}
	for i, word := range list {
		if word != strings.ToLower(word) || !isComponentName(word) {
			t.Errorf("%q must be one lower-case word", word)
		}
		if i > 0 && list[i-1] == word {
			t.Errorf("%q is listed twice", word)
		}
	}
	for _, word := range []string{"host", "find", "more", "client", "server", "test"} {
		if !isOrdinaryWord(word) {
			t.Errorf("%q must be on the list", word)
		}
	}
	for _, name := range []string{"ssh", "scp", "sftp", "ssh-keygen", "mod_rewrite"} {
		if isOrdinaryWord(name) {
			t.Errorf("%q is a program's name, not an ordinary word", name)
		}
	}
}

// builtInCounts is how many names the built-in table files under each
// kind. A change to a list must change the count here too.
var builtInCounts = map[cpe.ID]map[string]int{
	// Five server programs and seven client programs.
	idOpenSSH: {kindServer: 5, kindClient: 7},
	// httpd and apachectl; the core, 35 "Base" modules of release 2.4 and
	// two of release 2.2; 72 "Extension" modules of release 2.4 and three
	// of release 2.2. Of unstated default, because neither status says
	// whether a module is there by default: 12 "Experimental" modules of
	// release 2.4, one of release 2.2, and 5 "Deprecated" ones.
	idHTTPD: {kindServer: 2, kindCore: 1 + 35 + 2, kindModules: 72 + 3, kindUnstated: 12 + 1 + 5},
	// The two core modules and 35 built unless switched off; 29 not built
	// by default.
	idNginx: {kindCore: 2 + 35, kindModules: 29},
}

// TestBuiltInCounts checks the size of every list of the built-in table.
func TestBuiltInCounts(t *testing.T) {
	for id, want := range builtInCounts {
		got := map[string]int{}
		for _, kind := range builtInRow(t, id).kindOf {
			got[kind]++
		}
		for _, kind := range []string{kindServer, kindClient, kindCore, kindModules, kindUnstated} {
			if got[kind] != want[kind] {
				t.Errorf("%s: %d names under %s, want %d", id, got[kind], kind, want[kind])
			}
		}
	}
}

// TestLiftTakesOutTheModulesAScanSaw checks that a feature observed on a
// port lifts the scope of the module the table says it shows, and nothing
// else.
func TestLiftTakesOutTheModulesAScanSaw(t *testing.T) {
	tls, both := []string{FeatureTLS}, []string{FeatureTLS, FeatureHTTP2}
	cases := []struct {
		product  cpe.ID
		scope    string
		features []string
		want     string
	}{
		{idHTTPD, "module:mod_ssl", tls, ""},
		{idHTTPD, "module:mod_ssl", nil, "module:mod_ssl"},
		{idHTTPD, "module:mod_http2", tls, "module:mod_http2"},
		{idHTTPD, "module:mod_http2", both, ""},
		{idHTTPD, "module:mod_ssl,mod_proxy", tls, "module:mod_proxy"},
		{idHTTPD, "module:mod_ssl,mod_http2", both, ""},
		{idHTTPD, "module:mod_rewrite", both, "module:mod_rewrite"},
		{idHTTPD, output.ScopeClient, both, output.ScopeClient},
		{idHTTPD, "", both, ""},
		{idHTTPD, "region:north", both, "region:north"},
		{idNginx, "module:ngx_http_ssl_module", tls, ""},
		{idNginx, "module:ngx_http_v2_module", both, ""},
		{idNginx, "module:ngx_http_v2_module", tls, "module:ngx_http_v2_module"},
		// A TLS port says nothing of the mail and stream TLS modules.
		{idNginx, "module:ngx_mail_ssl_module", both, "module:ngx_mail_ssl_module"},
		// OpenSSH has no modules and no links.
		{idOpenSSH, output.ScopeClient, both, output.ScopeClient},
	}
	for _, c := range cases {
		if got := builtInRow(t, c.product).Lift(c.scope, c.features); got != c.want {
			t.Errorf("%s: Lift(%q, %v) = %q, want %q", c.product, c.scope, c.features, got, c.want)
		}
	}
	var missing *Product
	if got := missing.Lift("module:mod_ssl", both); got != "module:mod_ssl" {
		t.Errorf("a product with no row must leave a scope as it is, got %q", got)
	}
}

// TestFeatureLinksAreInTheTableNotTheCode checks that which module a feature
// shows comes from the table: the same feature lifts whatever module a row
// names for it.
func TestFeatureLinksAreInTheTableNotTheCode(t *testing.T) {
	table, err := Parse([]byte(validTable))
	if err != nil {
		t.Fatal(err)
	}
	product, _ := table.Product(idExample)
	if got := product.Lift("module:mod_one,mod_two", []string{FeatureTLS}); got != "module:mod_two" {
		t.Errorf("tls shows mod_one in this table: got %q, want module:mod_two", got)
	}
	swapped := strings.NewReplacer("modules: [mod_one]", "modules: [mod_two]", "modules: [mod_two]", "modules: [mod_one]").Replace(validTable)
	table, err = Parse([]byte(swapped))
	if err != nil {
		t.Fatal(err)
	}
	product, _ = table.Product(idExample)
	if got := product.Lift("module:mod_one,mod_two", []string{FeatureTLS}); got != "module:mod_one" {
		t.Errorf("with the links swapped tls shows mod_two: got %q, want module:mod_one", got)
	}
	if got := featureNames(); !slices.Equal(got, []string{FeatureHTTP2, FeatureTLS}) {
		t.Errorf("featureNames() = %q", got)
	}
}

// TestForDatabase checks the one place a run's table is loaded: the built-in
// one with no directory or a directory that has none, the directory's own
// when it has one, and an error when that one is broken.
func TestForDatabase(t *testing.T) {
	builtIn, err := ForDatabase("")
	if err != nil || builtIn.Len() < builtInRows {
		t.Fatalf("no directory: %v, %d rows", err, builtIn.Len())
	}
	dir := t.TempDir()
	if table, err := ForDatabase(dir); err != nil || table.Len() != builtIn.Len() {
		t.Errorf("a directory with no table must use the built-in one: %v", err)
	}
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte(validTable), 0o600); err != nil {
		t.Fatal(err)
	}
	if table, err := ForDatabase(dir); err != nil || table.Len() != 1 {
		t.Errorf("a directory's own table must be used: %v", err)
	}
	if err := os.WriteFile(path, []byte("products: []"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ForDatabase(dir); err == nil {
		t.Error("a broken table must stop the run, not fall back to the built-in one")
	}
}
