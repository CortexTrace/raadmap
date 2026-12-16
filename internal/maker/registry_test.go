package maker

import (
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

func TestLookupNamesTheMostSpecificBlock(t *testing.T) {
	table := fixtureTable(t)
	tests := []struct {
		address string
		vendor  string
		kind    string
	}{
		{"3c:22:fb:01:02:03", "Example Maker Ltd", output.AddressUniversal},
		{"3C-22-FB-FF-FF-FF", "Example Maker Ltd", output.AddressUniversal},
		{"0:1c:b3:9:85:15", "Orchard Devices, Inc.", output.AddressUniversal},
		// A small block inside a medium block inside a large one.
		{"70:b3:d5:a0:10:01", "Small Block Studio", output.AddressUniversal},
		{"70:b3:d5:a0:20:01", "Medium Block Works", output.AddressUniversal},
		// In the divided large block, but in none of its listed pieces:
		// the large block's own entry is the registry's, so no maker.
		{"70:b3:d5:b0:00:01", "", output.AddressUniversal},
		{"00:50:c2:00:10:01", "Individual Block Engineering", output.AddressUniversal},
		// The registry's own word for a holder it does not name.
		{"a0:b2:c4:00:00:01", "Private", output.AddressUniversal},
		// The group bit is set: the address names no single device.
		{"a1:b2:c4:00:00:01", "", ""},
		{"fc:ff:ff:00:00:01", "", output.AddressUniversal},
		{"nonsense", "", ""},
	}
	for _, test := range tests {
		vendor, kind := table.Lookup(test.address)
		if vendor != test.vendor || kind != test.kind {
			t.Errorf("Lookup(%q) = %q, %q; want %q, %q", test.address, vendor, kind, test.vendor, test.kind)
		}
	}
}

func TestALocalAddressIsNeverGivenAVendor(t *testing.T) {
	table := fixtureTable(t)
	// The same six bytes as Example Maker Ltd's block, with the local bit
	// set. Were the bit ignored, a block registered at that number would
	// name a maker for an address no maker assigned.
	table.add(largePrefixBits, 0x3e22fb, "Must Not Be Reported")
	vendor, kind := table.Lookup("3e:22:fb:01:02:03")
	if vendor != "" || kind != output.AddressLocal {
		t.Errorf("Lookup of a local address = %q, %q; want no vendor and %q", vendor, kind, output.AddressLocal)
	}
}

func TestANilTableStillTellsTheKind(t *testing.T) {
	var table *Table
	if vendor, kind := table.Lookup("3c:22:fb:01:02:03"); vendor != "" || kind != output.AddressUniversal {
		t.Errorf("nil table: %q, %q; want no vendor and %q", vendor, kind, output.AddressUniversal)
	}
	if vendor, kind := table.Lookup("da:a1:19:12:34:56"); vendor != "" || kind != output.AddressLocal {
		t.Errorf("nil table: %q, %q; want no vendor and %q", vendor, kind, output.AddressLocal)
	}
	if table.Blocks() != 0 || table.Sources() != nil || !table.Fetched().IsZero() || table.Stale(time.Now()) {
		t.Error("a nil table should hold nothing and not be stale")
	}
}

func TestABlockSharedByTwoOrganisationsNamesBoth(t *testing.T) {
	table := fixtureTable(t)
	vendor, _ := table.Lookup("08:00:30:00:00:01")
	if want := "First Sharer Corp / Second Sharer Institute"; vendor != want {
		t.Errorf("shared block = %q; want %q", vendor, want)
	}
}

func TestFillCompletesARecord(t *testing.T) {
	table := fixtureTable(t)
	n := output.Neighbour{HardwareAddress: "3C-22-FB-01-02-03"}
	table.Fill(&n)
	if n.HardwareAddress != "3c:22:fb:01:02:03" || n.AddressKind != output.AddressUniversal || n.Vendor != "Example Maker Ltd" {
		t.Errorf("Fill gave %+v", n)
	}
	local := output.Neighbour{HardwareAddress: "DA:A1:19:12:34:56", Vendor: "left over"}
	table.Fill(&local)
	if local.AddressKind != output.AddressLocal || local.Vendor != "" {
		t.Errorf("Fill of a local address gave %+v", local)
	}
	untouched := output.Neighbour{HardwareAddress: "(incomplete)", Vendor: "kept"}
	table.Fill(&untouched)
	if untouched.HardwareAddress != "(incomplete)" || untouched.Vendor != "kept" || untouched.AddressKind != "" {
		t.Errorf("Fill changed a record it could not read: %+v", untouched)
	}
	table.Fill(nil)
}

func TestStaleAfterNinetyDays(t *testing.T) {
	table := fixtureTable(t)
	if table.Stale(fixtureTime.Add(StaleAfter)) {
		t.Error("a copy exactly StaleAfter old should not be stale yet")
	}
	if !table.Stale(fixtureTime.Add(StaleAfter + time.Hour)) {
		t.Error("a copy older than StaleAfter should be stale")
	}
}
