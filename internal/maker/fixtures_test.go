package maker

import (
	"strings"
	"testing"
	"time"
)

// The fixtures below are written by hand in the layout of the IEEE's
// listings. Every organisation in them is made up; no row is copied from
// the real registry.

// largeListing is a small MA-L listing. It opens with a byte order mark,
// quotes a name that holds a comma, spreads one postal address over two
// lines, gives one block to two organisations, and ends with a block whose
// holder asked the IEEE not to publish its name.
const largeListing = "\ufeffRegistry,Assignment,Organization Name,Organization Address\r\n" +
	"MA-L,3C22FB,Example Maker Ltd,1 Sample Street Testville AU 2000\r\n" +
	"MA-L,001CB3,\"Orchard Devices, Inc.\",\"2 Orchard Road\nFruitvale US 95000\"\r\n" +
	"MA-L,70B3D5,Registry Holding Body,3 Standards Way Normtown US 08854\r\n" +
	"MA-L,080030,First Sharer Corp,4 Old Lane Earlyton GB\r\n" +
	"MA-L,080030,Second Sharer Institute,5 Old Lane Earlyton GB\r\n" +
	"MA-L,080030,First Sharer Corp,4 Old Lane Earlyton GB\r\n" +
	"MA-L,A0B2C4,Private,\r\n"

// mediumListing is a small MA-M listing.
const mediumListing = "Registry,Assignment,Organization Name,Organization Address\r\n" +
	"MA-M,70B3D5A,Medium Block Works,6 Middle Road Halfway NZ\r\n"

// smallListing is a small MA-S listing. Its block lies inside the medium
// block above, which lies inside a large one.
const smallListing = "Registry,Assignment,Organization Name,Organization Address\r\n" +
	"MA-S,70B3D5A01,Small Block Studio,7 Little Close Tinytown IE\r\n"

// olderListing is a small IAB listing.
const olderListing = "Registry,Assignment,Organization Name,Organization Address\r\n" +
	"IAB,0050C2001,Individual Block Engineering,8 Past Avenue Formerly DE\r\n"

// Registries the fixtures belong to, with addresses the tests fill in.
var (
	testLarge  = Registry{Name: "MA-L", PrefixBits: largePrefixBits}
	testMedium = Registry{Name: "MA-M", PrefixBits: mediumPrefixBits}
	testSmall  = Registry{Name: "MA-S", PrefixBits: smallPrefixBits}
	testOlder  = Registry{Name: "IAB", PrefixBits: smallPrefixBits}
)

// fixtureTime is when the fixture copy claims to have been downloaded.
var fixtureTime = time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)

// fixtureTable builds a table from the four fixture listings.
func fixtureTable(t *testing.T) *Table {
	t.Helper()
	table := newTable()
	listings := []struct {
		registry Registry
		text     string
	}{
		{testLarge, largeListing}, {testMedium, mediumListing}, {testSmall, smallListing}, {testOlder, olderListing},
	}
	for _, listing := range listings {
		blocks, skipped, err := parseListing(strings.NewReader(listing.text), listing.registry)
		if err != nil || skipped != 0 {
			t.Fatalf("%s fixture: %d skipped, error %v", listing.registry.Name, skipped, err)
		}
		for _, b := range blocks {
			table.add(listing.registry.PrefixBits, b.prefix, b.organisation)
		}
		table.sources = append(table.sources, Source{Registry: listing.registry.Name, URL: "https://example.test/" + listing.registry.Name, Blocks: len(blocks)})
	}
	table.fetched = fixtureTime
	return table
}
