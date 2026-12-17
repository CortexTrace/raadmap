package main

import (
	"regexp"
	"strings"
	"testing"
)

// This file holds the module path to one spelling: that of go.mod, which
// is in lower case. Go treats a module path as case-sensitive, so
// "go install" or an import with a capital in the path fails, and a path a
// reader copies from a page must be the one that works.
//
// A web address is another matter. The repository's is written with the
// capitals of the organisation that hosts it, and the host answers every
// spelling, so the check passes over the path where it stands in a web
// address: straight after "://".

// webAddressMark ends the scheme of a web address. A module path that
// follows it is part of an address a browser opens, not a path Go reads.
const webAddressMark = "://"

// modulePathOf reads the module path from the text of a go.mod file, or
// returns "" when it names none.
func modulePathOf(gomod string) string {
	for line := range strings.Lines(gomod) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "module" {
			return fields[1]
		}
	}
	return ""
}

// misspelt returns every place text names the module path in other
// capitals than the path's own, but for the places where it is part of a
// web address.
func misspelt(text, modulePath string) []string {
	anyCapitals := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(modulePath))
	var found []string
	for _, place := range anyCapitals.FindAllStringIndex(text, -1) {
		spelling := text[place[0]:place[1]]
		if spelling != modulePath && !strings.HasSuffix(text[:place[0]], webAddressMark) {
			found = append(found, spelling)
		}
	}
	return found
}

// TestTheModulePathIsSpeltAsGoModSpellsIt reads every file of the
// repository and fails where the module path is written with capitals
// go.mod does not have, outside a web address. The files are the tree's
// own (treeFiles), never a list, so a file added tomorrow is held like the
// rest.
func TestTheModulePathIsSpeltAsGoModSpellsIt(t *testing.T) {
	modulePath := modulePathOf(readPaper(t, "go.mod"))
	if modulePath == "" {
		t.Fatal("go.mod names no module, so nothing was checked")
	}
	for _, name := range treeFiles(t, repositoryRoot) {
		for _, spelling := range misspelt(readPaper(t, name), modulePath) {
			t.Errorf("%s writes the module path as %q; it is %q, in the capitals of go.mod", name, spelling, modulePath)
		}
	}
}

// TestTheCheckOfTheModulePathCatchesACapital holds the check itself: a
// path with a capital anywhere in it is found, wherever it stands in a
// line; the path as go.mod spells it is not; and neither is a web address,
// whatever its capitals.
func TestTheCheckOfTheModulePathCatchesACapital(t *testing.T) {
	const path = "example.test/owner/scanner"
	text := "go install example.test/Owner/scanner/cmd/scanner@latest\n" +
		"import \"example.test/owner/scanner/internal\" and EXAMPLE.TEST/owner/Scanner\n" +
		"git clone https://example.test/Owner/scanner.git\n" +
		"see https://example.test/owner/scanner/issues\n"
	found := misspelt(text, path)
	if len(found) != 2 || found[0] != "example.test/Owner/scanner" || found[1] != "EXAMPLE.TEST/owner/Scanner" {
		t.Errorf("misspelt = %q, want the two paths with capitals, and neither the path as it is spelt nor a web address", found)
	}
}

// organisation is the name of the organisation that hosts the repository,
// in the capitals it is registered with.
const organisation = "CortexTrace"

// hostedAddress finds the organisation's name where it follows a host in a
// web address, in any capitals: "://host/" and then the name.
var hostedAddress = regexp.MustCompile(`(?i)://[a-z0-9.-]+/(` + regexp.QuoteMeta(organisation) + `)/`)

// otherCapitals returns every spelling of the organisation's name in a
// web address of text that is not the registered one.
func otherCapitals(text string) []string {
	var found []string
	for _, match := range hostedAddress.FindAllStringSubmatch(text, -1) {
		if match[1] != organisation {
			found = append(found, match[1])
		}
	}
	return found
}

// TestAWebAddressCarriesTheOrganisationsCapitals reads every file of the
// repository and fails where a web address spells the organisation in
// other capitals than its own. The program sends such an address with its
// requests and writes one as the namespace of its XML report, and a
// namespace is compared letter for letter: it must be spelt one way from
// the first release on.
func TestAWebAddressCarriesTheOrganisationsCapitals(t *testing.T) {
	for _, name := range treeFiles(t, repositoryRoot) {
		for _, spelling := range otherCapitals(readPaper(t, name)) {
			t.Errorf("%s writes the organisation in a web address as %q; it is %q", name, spelling, organisation)
		}
	}
}

// TestTheCheckOfWebAddressesCatchesOtherCapitals holds the check itself:
// it finds the name in lower case after any host, and passes over the
// registered spelling and over a module path, which has no scheme.
func TestTheCheckOfWebAddressesCatchesOtherCapitals(t *testing.T) {
	lower := strings.ToLower(organisation)
	text := "xmlns=\"https://example.test/" + lower + "/scanner/xmlns/1\"\n" +
		"see https://example.test/" + organisation + "/scanner/issues\n" +
		"import \"example.test/" + lower + "/scanner/internal\"\n"
	found := otherCapitals(text)
	if len(found) != 1 || found[0] != lower {
		t.Errorf("otherCapitals = %q, want the one address in lower case", found)
	}
}
