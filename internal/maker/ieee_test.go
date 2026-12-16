package maker

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseListingReadsEveryRow(t *testing.T) {
	blocks, skipped, err := parseListing(strings.NewReader(largeListing), testLarge)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 {
		t.Errorf("skipped %d rows of a clean listing", skipped)
	}
	want := []block{
		{0x3c22fb, "Example Maker Ltd"},
		{0x001cb3, "Orchard Devices, Inc."},
		{0x70b3d5, "Registry Holding Body"},
		{0x080030, "First Sharer Corp"},
		{0x080030, "Second Sharer Institute"},
		{0x080030, "First Sharer Corp"},
		{0xa0b2c4, "Private"},
	}
	if len(blocks) != len(want) {
		t.Fatalf("read %d blocks; want %d: %+v", len(blocks), len(want), blocks)
	}
	for i := range want {
		if blocks[i] != want[i] {
			t.Errorf("block %d = %+v; want %+v", i, blocks[i], want[i])
		}
	}
}

func TestParseListingSkipsRowsThatDoNotFit(t *testing.T) {
	const listing = "Registry,Assignment,Organization Name,Organization Address\n" +
		"MA-L,3C22FB,Kept Maker,somewhere\n" +
		"MA-M,3C22FB0,Another Registry's Row,somewhere\n" + // wrong registry
		"MA-L,3C22F,Too Few Digits,somewhere\n" +
		"MA-L,3C22FB0,Too Many Digits,somewhere\n" +
		"MA-L,3C22FG,Not Hexadecimal,somewhere\n" +
		"MA-L,3C22FC,,no name\n" +
		"MA-L,3C22FD\n" + // too few columns
		"MA-L,3C22FE,\x07\x1b\n" // a name of control characters only
	blocks, skipped, err := parseListing(strings.NewReader(listing), testLarge)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].organisation != "Kept Maker" {
		t.Errorf("kept %+v; want only Kept Maker", blocks)
	}
	if skipped != 7 {
		t.Errorf("skipped %d rows; want 7", skipped)
	}
}

func TestParseListingCleansHostileNames(t *testing.T) {
	const escape = "\x1b[2J\x1b[31m"
	long := strings.Repeat("N", 4*maxNameRunes)
	listing := "Registry,Assignment,Organization Name,Organization Address\n" +
		"MA-L,3C22FB,\"Evil" + escape + " Maker\r\nSecond Line\tTabbed\",x\n" +
		"MA-L,3C22FC," + long + ",x\n" +
		"MA-L,3C22FD,Right\u202eto\u200bLeft,x\n" +
		"MA-L,3C22FE,Bad\xff\xfeBytes,x\n"
	blocks, _, err := parseListing(strings.NewReader(listing), testLarge)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 4 {
		t.Fatalf("read %d blocks; want 4", len(blocks))
	}
	if got, want := blocks[0].organisation, "Evil[2J[31m Maker Second Line Tabbed"; got != want {
		t.Errorf("escape sequences and line breaks: %q; want %q", got, want)
	}
	if got := utf8.RuneCountInString(blocks[1].organisation); got != maxNameRunes {
		t.Errorf("a long name was kept at %d characters; want %d", got, maxNameRunes)
	}
	if got, want := blocks[2].organisation, "RighttoLeft"; got != want {
		t.Errorf("characters that reorder or hide text: %q; want %q", got, want)
	}
	if got, want := blocks[3].organisation, "BadBytes"; got != want {
		t.Errorf("bytes that are not text: %q; want %q", got, want)
	}
	for _, b := range blocks {
		for _, r := range b.organisation {
			if r < ' ' || r == 0x7f {
				t.Errorf("control character %U left in %q", r, b.organisation)
			}
		}
	}
}

func TestParseListingRefusesWhatIsNotAListing(t *testing.T) {
	for name, text := range map[string]string{
		"empty":            "",
		"a web page":       "<!DOCTYPE html>\n<html><head><title>Blocked</title></head></html>\n",
		"another header":   "Name,Number,Address\nMA-L,3C22FB,Example Maker Ltd\n",
		"header only":      "Registry,Assignment,Organization Name,Organization Address\n",
		"no row that fits": "Registry,Assignment,Organization Name,Organization Address\nMA-M,3C22FB0,Other,x\n",
	} {
		if _, _, err := parseListing(strings.NewReader(text), testLarge); !errors.Is(err, errLayout) {
			t.Errorf("%s: error %v; want errLayout", name, err)
		}
	}
}

func TestParseListingRefusesADamagedListing(t *testing.T) {
	var listing strings.Builder
	listing.WriteString("Registry,Assignment,Organization Name,Organization Address\n")
	listing.WriteString("MA-L,3C22FB,Kept Maker,x\n")
	for range maxSkippedRows + 1 {
		listing.WriteString("garbage\n")
	}
	if _, _, err := parseListing(strings.NewReader(listing.String()), testLarge); !errors.Is(err, errLayout) {
		t.Errorf("error %v; want errLayout for a listing of mostly unreadable rows", err)
	}
}

func TestRegistriesAreTheIEEEsOwnOverHTTPS(t *testing.T) {
	const host = "https://standards-oui.ieee.org/"
	seen := make(map[string]bool)
	for _, registry := range Registries() {
		if !strings.HasPrefix(registry.URL, host) || !strings.HasSuffix(registry.URL, ".csv") {
			t.Errorf("%s is downloaded from %q; want a CSV file under %s", registry.Name, registry.URL, host)
		}
		if registry.PrefixBits != largePrefixBits && registry.PrefixBits != mediumPrefixBits && registry.PrefixBits != smallPrefixBits {
			t.Errorf("%s has a prefix of %d bits", registry.Name, registry.PrefixBits)
		}
		if seen[registry.Name] || seen[registry.URL] {
			t.Errorf("%s is listed twice", registry.Name)
		}
		seen[registry.Name], seen[registry.URL] = true, true
	}
	for _, name := range []string{"MA-L", "MA-M", "MA-S"} {
		if !seen[name] {
			t.Errorf("the %s registry is not downloaded", name)
		}
	}
}
