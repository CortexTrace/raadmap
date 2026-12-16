package vuln

import (
	"slices"
	"testing"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// The records below are invented, like those of scope_test.go.

// idNginx is the identifier nginx's records are filed under.
var idNginx = cpe.ID{Part: cpe.PartApplication, Vendor: "f5", Product: "nginx"}

// Records of a web server that name three of its optional modules: the one
// that gives it TLS, the one that gives it HTTP/2 and one a scan cannot see
// at work.
var featureRecords = map[string]record{
	"CVE-2099-60001": {Score: 7.4, Summary: "mod_ssl in the server accepts a renegotiation it should refuse."},
	"CVE-2099-60002": {Score: 7.5, Summary: "mod_http2 in the server keeps a stream open after a reset."},
	"CVE-2099-60003": {Score: 9.1, Summary: "mod_rewrite in the server maps a crafted URL to a file."},
	"CVE-2099-60004": {Score: 5.0, Summary: "mod_ssl with mod_proxy forwards a client certificate it should drop."},
}

// Records of a front server that name its TLS module.
var frontRecords = map[string]record{
	"CVE-2099-61001": {Score: 6.5, Summary: "The ngx_http_ssl_module module of the server reuses a session it should not."},
}

// scopeByID maps each listed vulnerability to its scope.
func scopeByID(list []output.Vulnerability) map[string]string {
	scopes := map[string]string{}
	for _, v := range list {
		scopes[v.ID] = v.Scope
	}
	return scopes
}

// addProduct files more records in an index under another product.
func addProduct(ix *Index, productID string, records map[string]record) {
	ix.covered[productID] = true
	for id, r := range records {
		ix.data.Records[id] = r
		ix.data.Products[productID] = append(ix.data.Products[productID], applicability{ID: id, Criteria: []Criterion{{}}})
	}
}

// TestWhatTheScanSawLiftsAModuleScope checks that a module scope is lifted
// only by what the record itself holds: a port that answered over TLS has
// shown the TLS module at work, one that chose HTTP/2 has shown that module
// too, and nothing lifts a module the scan cannot see.
func TestWhatTheScanSawLiftsAModuleScope(t *testing.T) {
	cases := []struct {
		name string
		tls  *tlsinfo.Info
		want map[string]string
	}{
		{"a plain port", nil, map[string]string{"CVE-2099-60001": "module:mod_ssl", "CVE-2099-60002": "module:mod_http2",
			"CVE-2099-60003": "module:mod_rewrite", "CVE-2099-60004": "module:mod_ssl,mod_proxy"}},
		{"a port that answered over TLS", &tlsinfo.Info{Version: "TLS 1.3"}, map[string]string{"CVE-2099-60001": "",
			"CVE-2099-60002": "module:mod_http2", "CVE-2099-60003": "module:mod_rewrite", "CVE-2099-60004": "module:mod_proxy"}},
		{"a port that chose HTTP/1.1", &tlsinfo.Info{Version: "TLS 1.3", ALPN: "http/1.1"}, map[string]string{"CVE-2099-60001": "",
			"CVE-2099-60002": "module:mod_http2", "CVE-2099-60003": "module:mod_rewrite", "CVE-2099-60004": "module:mod_proxy"}},
		{"a port that chose HTTP/2", &tlsinfo.Info{Version: "TLS 1.3", ALPN: "h2"}, map[string]string{"CVE-2099-60001": "",
			"CVE-2099-60002": "", "CVE-2099-60003": "module:mod_rewrite", "CVE-2099-60004": "module:mod_proxy"}},
	}
	for _, c := range cases {
		ix := memoryIndex(idHTTPD.String(), featureRecords)
		records := []output.Record{{IP: "127.0.0.1", Port: 443, Product: productHTTPD, Version: "2.4.62", TLS: c.tls}}
		Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{Components: builtInComponents(t)})
		got := scopeByID(records[0].Vulnerabilities)
		scoped := 0
		for id, want := range c.want {
			if got[id] != want {
				t.Errorf("%s: %s has the scope %q, want %q", c.name, id, got[id], want)
			}
			if want != "" {
				scoped++
			}
		}
		if records[0].VulnerabilitiesScoped != scoped {
			t.Errorf("%s: the record counts %d scoped, want %d", c.name, records[0].VulnerabilitiesScoped, scoped)
		}
	}
}

// TestALiftedMatchIsListedWithTheUnscoped checks the order: on a TLS port
// the TLS module's match takes its place by score among the unscoped ones,
// ahead of the higher-scored match that still needs a module.
func TestALiftedMatchIsListedWithTheUnscoped(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), featureRecords)
	records := []output.Record{{IP: "127.0.0.1", Port: 443, Product: productHTTPD, Version: "2.4.62", TLS: &tlsinfo.Info{}}}
	Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{Components: builtInComponents(t)})
	want := []string{"CVE-2099-60001", "CVE-2099-60003", "CVE-2099-60002", "CVE-2099-60004"}
	if got := vulnIDs(records[0].Vulnerabilities); !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

// TestWhatTheScanSawIsSaidOfTheFrontServer checks a port a front server
// answered: the TLS session ends at the front server, so it lifts the front
// server's TLS module and says nothing of the application behind it.
func TestWhatTheScanSawIsSaidOfTheFrontServer(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), featureRecords)
	addProduct(ix, idNginx.String(), frontRecords)
	records := []output.Record{{IP: "127.0.0.1", Port: 443, Product: productHTTPD, Version: "2.4.62",
		Via: &output.Via{Product: "nginx", Version: "1.27.5"}, TLS: &tlsinfo.Info{Version: "TLS 1.3", ALPN: "h2"}}}
	Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{Components: builtInComponents(t)})
	got := scopeByID(records[0].Vulnerabilities)
	if got["CVE-2099-61001"] != "" {
		t.Errorf("the front server's TLS module was seen at work, yet its match has the scope %q", got["CVE-2099-61001"])
	}
	if got["CVE-2099-60001"] != "module:mod_ssl" || got["CVE-2099-60002"] != "module:mod_http2" {
		t.Errorf("the application behind the front server was not seen: scopes %q and %q, want both kept",
			got["CVE-2099-60001"], got["CVE-2099-60002"])
	}
}

// TestFeaturesOfARecord checks the reading of a record, which is the only
// place a feature comes from.
func TestFeaturesOfARecord(t *testing.T) {
	cases := []struct {
		rec  output.Record
		want []string
	}{
		{output.Record{}, nil},
		{output.Record{Port: 443}, nil},
		{output.Record{TLS: &tlsinfo.Info{}}, []string{components.FeatureTLS}},
		{output.Record{TLS: &tlsinfo.Info{ALPN: "http/1.1"}}, []string{components.FeatureTLS}},
		{output.Record{TLS: &tlsinfo.Info{ALPN: "h2"}}, []string{components.FeatureTLS, components.FeatureHTTP2}},
	}
	for _, c := range cases {
		if got := featuresOf(c.rec); !slices.Equal(got, c.want) {
			t.Errorf("featuresOf(%+v) = %v, want %v", c.rec, got, c.want)
		}
	}
}

// TestLookupTakesFeaturesFromTheQuery checks the query's own field, which a
// caller without a record uses.
func TestLookupTakesFeaturesFromTheQuery(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), featureRecords)
	result, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: "2.4.62", Components: builtInComponents(t),
		Features: []string{components.FeatureTLS, components.FeatureHTTP2}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Scoped != 2 {
		t.Errorf("%d scoped, want 2: the TLS and HTTP/2 modules were seen", result.Scoped)
	}
}
