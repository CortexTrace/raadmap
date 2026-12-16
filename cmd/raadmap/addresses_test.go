package main

import (
	"regexp"
	"strings"
	"testing"
)

// This file holds the address of the repository to one spelling: the
// module path of go.mod, which is in lower case. Go treats a module path as
// case-sensitive, so "go install" with a capital in the path fails, and an
// address a reader copies from a page must be the one that works.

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
// capitals than the path's own.
func misspelt(text, modulePath string) []string {
	anyCapitals := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(modulePath))
	var found []string
	for _, spelling := range anyCapitals.FindAllString(text, -1) {
		if spelling != modulePath {
			found = append(found, spelling)
		}
	}
	return found
}

// TestTheRepositoryAddressIsSpeltAsTheModulePath reads every file of the
// repository and fails where the address of the repository is written
// with capitals the module path does not have. The files are the tree's
// own (treeFiles), never a list, so a file added tomorrow is held like the
// rest.
func TestTheRepositoryAddressIsSpeltAsTheModulePath(t *testing.T) {
	modulePath := modulePathOf(readPaper(t, "go.mod"))
	if modulePath == "" {
		t.Fatal("go.mod names no module, so nothing was checked")
	}
	for _, name := range treeFiles(t, repositoryRoot) {
		for _, spelling := range misspelt(readPaper(t, name), modulePath) {
			t.Errorf("%s writes the repository's address as %q; it is %q, in the capitals of go.mod", name, spelling, modulePath)
		}
	}
}

// TestTheCheckOfTheAddressCatchesACapital holds the check itself: an
// address with a capital anywhere in it is found, wherever it stands in a
// line, and the path as go.mod spells it is not.
func TestTheCheckOfTheAddressCatchesACapital(t *testing.T) {
	const path = "example.test/owner/scanner"
	text := "git clone https://example.test/Owner/scanner.git\n" +
		"see https://example.test/owner/scanner/issues and EXAMPLE.TEST/owner/Scanner\n"
	found := misspelt(text, path)
	if len(found) != 2 || found[0] != "example.test/Owner/scanner" || found[1] != "EXAMPLE.TEST/owner/Scanner" {
		t.Errorf("misspelt = %q, want the two addresses with capitals and not the one without", found)
	}
}
