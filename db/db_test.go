package db

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/probe"
)

// TestDatabaseIsValid fails on any entry without a valid source or whose
// regular expression does not compile; Load applies both checks.
func TestDatabaseIsValid(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatalf("fingerprint database is invalid:\n%v", err)
	}
	if d.Len() == 0 {
		t.Fatal("fingerprint database is empty")
	}
}

// TestThirdPartyEntriesAreRecorded makes sure every third-party source names
// an entry that exists in THIRD_PARTY.md.
func TestThirdPartyEntriesAreRecorded(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := os.ReadFile("../THIRD_PARTY.md")
	if err != nil {
		t.Fatalf("THIRD_PARTY.md is required: %v", err)
	}
	for _, e := range d.Entries() {
		if e.Source.Kind == fingerprint.KindThirdParty && !strings.Contains(string(ledger), e.Source.Entry) {
			t.Errorf("%s cites third-party entry %q, which THIRD_PARTY.md does not list", e.ID, e.Source.Entry)
		}
	}
}

// TestNoUDPRequestMatchesAsItsOwnAnswer sends every UDP request back as
// its own answer, as the echo service does, and fails if a fingerprint
// matches it. A service that answers anything alike is sent the off-port
// requests (probe.OffPortDatagrams), so an entry that took a copy of a
// request for an answer would name a protocol the port does not speak.
func TestNoUDPRequestMatchesAsItsOwnAnswer(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	to := netip.MustParseAddrPort("192.0.2.9:40000")
	for _, req := range probe.Datagrams() {
		if m, ok := d.Match(req.ID, req.Build(to)); ok {
			t.Errorf("an echo of %s matches %s (%s)", req.ID, m.ID, m.Product)
		}
	}
}
