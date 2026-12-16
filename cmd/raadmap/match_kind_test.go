package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file checks, end to end, how a scan and a lookup say a match was
// made. A record known to be exploited that names no release of its product
// is listed, because such a record is never left out, but no version was
// held against it. It is a match from the product alone, and no format may
// call it a version match.

// The invented records of the key-value store: one that names no release
// and is known to be exploited, and an ordinary one.
const (
	noReleaseRecord = "CVE-2099-77001"
	ordinaryRecord  = "CVE-2099-77002"
	// notComparedCondition is the condition the first is listed under.
	notComparedCondition = "the record names no release of the product, so the version was not compared"
	// storeVersion is the version the stand-in store states.
	storeVersion = "7.4.11"
)

// matchKindIndex builds the index of the two records.
func matchKindIndex(t *testing.T) {
	t.Helper()
	localIndexOf(t, map[cpe.ID][]madeUp{productRedis: {
		{id: noReleaseRecord, score: 9.0, description: "A packaging fault lets a script leave its sandbox.", exploited: true, noRelease: true},
		{id: ordinaryRecord, score: 5.0, description: "The store mishandles a long key."},
	}})
}

// matchKinds maps each vulnerability a decoded list holds to how it says
// it was matched.
func matchKinds(t *testing.T, list any) map[string]string {
	t.Helper()
	entries, _ := list.([]any)
	kinds := map[string]string{}
	for _, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("an entry of vulnerabilities is not an object: %v", item)
		}
		id, _ := entry["id"].(string)
		kinds[id], _ = entry["match"].(string)
		if entry["confirmed"] != false {
			t.Errorf("%s: confirmed = %v, want false: nothing was tested", id, entry["confirmed"])
		}
	}
	return kinds
}

// wantKinds fails unless the two records are matched as they must be: the
// one that names no release from the product alone, the other from the
// version.
func wantKinds(t *testing.T, where string, kinds map[string]string) {
	t.Helper()
	if kinds[noReleaseRecord] != output.MatchProduct || kinds[ordinaryRecord] != output.MatchVersion || len(kinds) != 2 {
		t.Errorf("%s: the matches are %v, want %s from the %s and %s from the %s",
			where, kinds, noReleaseRecord, output.MatchProduct, ordinaryRecord, output.MatchVersion)
	}
}

// TestScanSaysAProductMatchIsNotAVersionMatch takes the record that names
// no release through a scan, in every format. Before, that record was
// printed as "version match, not confirmed" beside a condition that said
// the version was not compared.
func TestScanSaysAProductMatchIsNotAVersionMatch(t *testing.T) {
	matchKindIndex(t)
	port := keyValueServer(t, storeVersion)
	text, lines, document := scanOutputs(t, port)

	wantAll(t, "the report", text,
		noReleaseRecord+"  high  9.0  KNOWN EXPLOITED  product match, version not compared\n"+
			"          Condition: "+notComparedCondition+".\n",
		ordinaryRecord+"  high  5.0  version match, not confirmed\n",
	)
	wantAll(t, "the report", flat(text),
		"Vulnerabilities: 2 may apply, 1 known to be exploited; 2 not confirmed by a test.")
	if got := strings.Count(text, "version match, not confirmed"); got != 1 {
		t.Errorf("the report says %q on %d lines, want only the line of %s:\n%s", "version match, not confirmed", got, ordinaryRecord, text)
	}

	wantKinds(t, "the JSON lines", matchKinds(t, portOf(t, lines, port)["vulnerabilities"]))
	wantAll(t, "the XML", document,
		`<raad:vulnerability id="`+noReleaseRecord+`" severity="high" score="9" known_exploited="true" match="product" confirmed="false"`,
		`condition="`+notComparedCondition+`"></raad:vulnerability>`,
		`<raad:vulnerability id="`+ordinaryRecord+`" severity="high" score="5" known_exploited="false" match="version" confirmed="false"`)
}

// TestLookupSaysAProductMatchIsNotAVersionMatch is the same case in "vuln
// lookup -json", whose entries carry the same field.
func TestLookupSaysAProductMatchIsNotAVersionMatch(t *testing.T) {
	matchKindIndex(t)
	got := raadmap("", "vuln", "lookup", "-json", "Redis", storeVersion)
	if got.code != exitOK {
		t.Fatalf("the lookup exited %d: %s", got.code, got.stderr)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(got.stdout), &report); err != nil {
		t.Fatalf("the lookup did not print JSON: %v\n%s", err, got.stdout)
	}
	wantKinds(t, "the lookup", matchKinds(t, report["vulnerabilities"]))
}
