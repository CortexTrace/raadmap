package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This file holds the licence papers to go.mod. A module the program is
// built from is compiled into every copy of it, and its licence asks for
// its notice and its text to go with that copy. Three papers must therefore
// name every module go.mod names:
//
//   - THIRD_PARTY.md, with the version, the licence and where it was checked;
//   - NOTICE, with the module's copyright notice;
//   - CONTRIBUTING.md, which tells a contributor what the program depends on.
//
// A paper names a module only on a line that names it as a component: the
// line begins with the module's path and gives its licence. A sentence that
// mentions the path in passing is not such a line, so a module cannot count
// as recorded because another module's row happens to speak of it.
//
// The Go standard library and runtime are compiled in as well, with no line
// in go.mod but the Go release it names. THIRD_PARTY.md and NOTICE name
// them the same way, and THIRD_PARTY.md with that release.
//
// A module added to go.mod, or moved to another version, fails the test
// until the papers say so.
//
// NOTICE must also carry each module's copyright lines as the module
// itself states them, in the licence file (and the notice file, where it
// ships one) of the copy the program is built from, in the module cache.

// module is one requirement of go.mod.
type module struct {
	// path is the module's import path, for example "golang.org/x/net".
	path string
	// version is the version go.mod asks for, for example "v0.65.0".
	version string
}

// requiredModules reads the requirements of a go.mod file: every module a
// "require" line or a "require ( ... )" block names, the indirect ones
// included, because an indirect module is compiled in like any other.
func requiredModules(gomod string) []module {
	var modules []module
	inBlock := false
	for line := range strings.Lines(gomod) {
		// A comment says nothing about what is required ("// indirect").
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "require" && fields[1] == "(":
			inBlock = true
		case len(fields) == 1 && fields[0] == ")":
			inBlock = false
		case inBlock && len(fields) == 2:
			modules = append(modules, module{path: fields[0], version: fields[1]})
		case len(fields) == 3 && fields[0] == "require":
			modules = append(modules, module{path: fields[1], version: fields[2]})
		}
	}
	return modules
}

// goRelease reads the Go release a go.mod file names with its "go" line,
// for example "1.26.4", or "" when it has none.
func goRelease(gomod string) string {
	for line := range strings.Lines(gomod) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "go" {
			return fields[1]
		}
	}
	return ""
}

// standardLibrary is the name the papers give the code of the Go release
// that is compiled into the program. It stands where a module's path does.
const standardLibrary = "The Go standard library and runtime"

// lineMarks begin a line that is an item of a list or a row of a table. A
// component is named at the start of the line after them.
var lineMarks = []string{"- ", "| "}

// codeMark is the backtick a path may be written between.
const codeMark = "`"

// afterName lists what follows a component's name where a line records it:
// the bar that ends its cell of a table, the bracket that opens its licence
// or the colon before its licence files. A word there means a sentence that
// happens to begin with the name, and more of a path means another module.
const afterName = "|(:"

// licenceWords are how a line gives a licence: by the name of one of the
// licences a dependency may have (CONTRIBUTING.md, "No new dependency"), or
// by the name of the licence file an archive carries.
var licenceWords = []string{"MIT", "Apache", "BSD", "ISC", "LICENSE"}

// wordBreaks separate the words of a line when a version is looked for.
const wordBreaks = " |,;()"

// namesComponent reports whether a line names a component with its
// licence: after the mark of a list item or of a table row it begins with
// the name, alone or in backticks, one of afterName follows, and the rest
// of the line gives a licence. With a version, the rest must also hold that
// version as a word of its own.
func namesComponent(line, name, version string) bool {
	rest := strings.TrimSpace(line)
	for _, mark := range lineMarks {
		rest = strings.TrimPrefix(rest, mark)
	}
	rest, found := strings.CutPrefix(strings.TrimPrefix(rest, codeMark), name)
	if !found {
		return false
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, codeMark))
	if rest == "" || !strings.ContainsAny(rest[:1], afterName) {
		return false
	}
	words := strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune(wordBreaks, r) })
	if version != "" && !slices.Contains(words, version) {
		return false
	}
	return slices.ContainsFunc(licenceWords, func(word string) bool { return strings.Contains(rest, word) })
}

// namedIn reports whether a paper has a line that names the component.
func namedIn(paper, name, version string) bool {
	for line := range strings.Lines(paper) {
		if namesComponent(line, name, version) {
			return true
		}
	}
	return false
}

// unnamed returns the modules a paper does not name as components, each
// with its version when withVersion is set.
func unnamed(paper string, modules []module, withVersion bool) []string {
	var missing []string
	for _, m := range modules {
		version := ""
		if withVersion {
			version = m.version
		}
		if !namedIn(paper, m.path, version) {
			missing = append(missing, m.path+" "+m.version)
		}
	}
	return missing
}

// readPaper reads a file of the repository, given from its root.
func readPaper(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(repositoryRoot, filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("%s is required: %v", name, err)
	}
	return string(text)
}

// TestEveryModuleIsNamedInTheLicencePapers reads go.mod and checks that
// each module it requires is named in the three papers, and with its
// version in THIRD_PARTY.md.
func TestEveryModuleIsNamedInTheLicencePapers(t *testing.T) {
	modules := requiredModules(readPaper(t, "go.mod"))
	if len(modules) == 0 {
		t.Fatal("go.mod was read as requiring no module, so nothing was checked")
	}
	for _, paper := range []struct {
		name        string
		withVersion bool
	}{
		{"THIRD_PARTY.md", true},
		{"NOTICE", false},
		{"CONTRIBUTING.md", false},
	} {
		for _, missing := range unnamed(readPaper(t, paper.name), modules, paper.withVersion) {
			t.Errorf("go.mod requires %s, which no line of %s names as a component, with its path at the start and its licence. "+
				"A module compiled into the program is recorded there (see CONTRIBUTING.md, \"No new dependency\")", missing, paper.name)
		}
	}
}

// TestTheGoReleaseIsNamedInTheLicencePapers checks that THIRD_PARTY.md and
// NOTICE name the Go standard library and runtime as a component, with
// their licence, and THIRD_PARTY.md with the Go release go.mod names: that
// code is compiled into every copy of the program like a module's.
func TestTheGoReleaseIsNamedInTheLicencePapers(t *testing.T) {
	release := goRelease(readPaper(t, "go.mod"))
	if release == "" {
		t.Fatal("go.mod was read as naming no Go release, so nothing was checked")
	}
	if !namedIn(readPaper(t, "THIRD_PARTY.md"), standardLibrary, release) {
		t.Errorf("no line of THIRD_PARTY.md begins with %q and gives its licence and the Go release of go.mod, %s", standardLibrary, release)
	}
	if !namedIn(readPaper(t, "NOTICE"), standardLibrary, "") {
		t.Errorf("no line of NOTICE begins with %q and gives its licence", standardLibrary)
	}
}

// TestTheLicenceCheckCatchesANewModule holds the check itself, on a go.mod
// and papers written here: a module added in a block, one added on a line
// of its own, an indirect one and a module whose version moved are each
// reported, and the modules the papers do name are not. A module that a
// paper only mentions, in a sentence or in the row of another module, is
// reported as well: a mention is not a record.
func TestTheLicenceCheckCatchesANewModule(t *testing.T) {
	const gomod = `module example.test/scanner

go 1.26.4

require (
	example.test/named v1.2.3
	example.test/moved v2.0.0
	example.test/added v0.1.0
	example.test/mentioned v0.5.0
)

require example.test/alone v0.3.0

require example.test/indirect v0.4.0 // indirect
`
	const paper = "| `example.test/named` | v1.2.3 | MIT | checked in its archive, beside `example.test/mentioned` v0.5.0 under MIT |\n" +
		"| `example.test/moved` | v1.9.0 | MIT | its archive |\n" +
		"`example.test/mentioned` v0.5.0 comes with the first, under the MIT licence.\n"

	modules := requiredModules(gomod)
	wantModules := []module{
		{"example.test/named", "v1.2.3"}, {"example.test/moved", "v2.0.0"}, {"example.test/added", "v0.1.0"},
		{"example.test/mentioned", "v0.5.0"}, {"example.test/alone", "v0.3.0"}, {"example.test/indirect", "v0.4.0"},
	}
	if !slices.Equal(modules, wantModules) {
		t.Fatalf("modules read = %v, want %v", modules, wantModules)
	}
	if release := goRelease(gomod); release != "1.26.4" {
		t.Errorf("Go release read = %q, want 1.26.4", release)
	}
	withVersion := unnamed(paper, modules, true)
	if want := []string{"example.test/moved v2.0.0", "example.test/added v0.1.0", "example.test/mentioned v0.5.0", "example.test/alone v0.3.0", "example.test/indirect v0.4.0"}; !slices.Equal(withVersion, want) {
		t.Errorf("with versions held, unnamed = %v, want %v", withVersion, want)
	}
	byPath := unnamed(paper, modules, false)
	if want := []string{"example.test/added v0.1.0", "example.test/mentioned v0.5.0", "example.test/alone v0.3.0", "example.test/indirect v0.4.0"}; !slices.Equal(byPath, want) {
		t.Errorf("by path alone, unnamed = %v, want %v", byPath, want)
	}
}

// TestALineNamesAComponentOnlyWithItsPathAndItsLicence holds the reading of
// one line, in each form a paper uses: a row of a table, a notice, an item
// of a list. A line that begins with a longer path, gives no licence, gives
// another version, names the path anywhere but at its start, or is a
// sentence that begins with the path is refused.
func TestALineNamesAComponentOnlyWithItsPathAndItsLicence(t *testing.T) {
	const name, version = "example.test/net", "v0.65.0"
	for _, line := range []string{
		"| `example.test/net` | v0.65.0 | BSD-3-Clause | its archive |",
		"example.test/net (BSD-3-Clause, with a patent grant)",
		"  - `example.test/net`: its `LICENSE` and its `PATENTS`;",
		"  - `example.test/net` (BSD-3-Clause), which discovery uses;",
	} {
		if !namesComponent(line, name, "") {
			t.Errorf("not read as naming the component: %s", line)
		}
	}
	if !namesComponent("| `example.test/net` | v0.65.0 | BSD-3-Clause | its archive |", name, version) {
		t.Error("a row that gives the version is not read as naming the component with it")
	}
	for _, line := range []string{
		"| `example.test/net/v2` | v0.65.0 | BSD-3-Clause | its archive |",
		"| `example.test/network` | v0.65.0 | BSD-3-Clause | its archive |",
		"| `example.test/net` | v0.65.0 |  | its archive |",
		"| `example.test/net` | v0.65.00 | BSD-3-Clause | its archive |",
		"| `example.test/sys` | v0.65.0 | BSD-3-Clause | as `example.test/net` v0.65.0 |",
		"The licence (BSD-3-Clause) of `example.test/net` v0.65.0 is in its archive.",
		"`example.test/net`",
		"`example.test/net` v0.65.0 is under BSD-3-Clause, as its archive says.",
		"example.test/net is the networking library (BSD-3-Clause).",
	} {
		if namesComponent(line, name, version) {
			t.Errorf("read as naming the component with its licence and version: %s", line)
		}
	}
}

// How a module states its copyright, and where.
const (
	// copyrightStart begins a line that states a copyright, as in
	// "Copyright 2009 The Go Authors." or "Copyright (c) 2011-2019
	// Canonical Ltd". A sentence of a licence that only uses the word
	// ("The above copyright notice ...") does not begin with it.
	copyrightStart = "Copyright "
	// licenceFile is the file of a module that holds its licence.
	licenceFile = "LICENSE"
	// noticeFile is the file an Apache-licensed module may ship beside its
	// licence, with notices that must go with every copy.
	noticeFile = "NOTICE"
)

// copyrightLines returns the lines of a licence or notice file that state
// a copyright, without the space around them, in the order of the file.
func copyrightLines(text string) []string {
	var lines []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, copyrightStart) {
			lines = append(lines, line)
		}
	}
	return lines
}

// noticeEntry returns the lines of a component's entry in NOTICE, without
// the space around them: the line that names the component (see
// namesComponent) and the lines after it, up to the first empty one.
func noticeEntry(notice, name string) []string {
	var entry []string
	inEntry := false
	for line := range strings.Lines(notice) {
		switch {
		case !inEntry && namesComponent(line, name, ""):
			inEntry = true
		case inEntry && strings.TrimSpace(line) == "":
			return entry
		}
		if inEntry {
			entry = append(entry, strings.TrimSpace(line))
		}
	}
	return entry
}

// missingCopyrights returns the copyright lines of a module's own files
// that its entry in NOTICE does not carry, word for word.
func missingCopyrights(notice, name string, moduleFiles ...string) []string {
	entry := noticeEntry(notice, name)
	var missing []string
	for _, text := range moduleFiles {
		for _, line := range copyrightLines(text) {
			if !slices.Contains(entry, line) && !slices.Contains(missing, line) {
				missing = append(missing, line)
			}
		}
	}
	return missing
}

// moduleDirectory returns the folder of the module cache that holds the
// copy of a module the program is built from. It asks the go command, which
// knows where the cache is and how it spells a path; the proxy is switched
// off for the question, so it is answered from this machine or not at all.
func moduleDirectory(t *testing.T, m module) string {
	t.Helper()
	list := exec.Command("go", "list", "-m", "-f", "{{.Version}} {{.Dir}}", m.path)
	list.Dir = repositoryRoot
	list.Env = append(os.Environ(), "GOPROXY=off")
	answer, err := list.Output()
	if err != nil {
		t.Fatalf("go list -m %s: %v", m.path, err)
	}
	version, directory, _ := strings.Cut(strings.TrimSpace(string(answer)), " ")
	if version != m.version || directory == "" {
		t.Fatalf("the module cache holds no copy of %s %s (go list answered %q); fetch it with go mod download", m.path, m.version, answer)
	}
	return directory
}

// TestNOTICECarriesEachModulesCopyrightLines reads, for every module go.mod
// requires, the licence file of the copy in the module cache, and its
// notice file when it ships one, and checks that the module's entry in
// NOTICE carries every copyright line they state, word for word. A licence
// asks that its copyright notice goes with every copy, and the notice of a
// new version is not always the notice of the one before it.
func TestNOTICECarriesEachModulesCopyrightLines(t *testing.T) {
	notice := readPaper(t, "NOTICE")
	modules := requiredModules(readPaper(t, "go.mod"))
	if len(modules) == 0 {
		t.Fatal("go.mod was read as requiring no module, so nothing was checked")
	}
	for _, m := range modules {
		directory := moduleDirectory(t, m)
		licence, err := os.ReadFile(filepath.Join(directory, licenceFile))
		if err != nil {
			t.Fatalf("%s %s: its licence file is required: %v", m.path, m.version, err)
		}
		if len(copyrightLines(string(licence))) == 0 {
			t.Errorf("%s %s: no copyright line was read from its %s, so nothing was checked", m.path, m.version, licenceFile)
		}
		ownNotice, err := os.ReadFile(filepath.Join(directory, noticeFile))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s %s: %v", m.path, m.version, err)
		}
		for _, line := range missingCopyrights(notice, m.path, string(licence), string(ownNotice)) {
			t.Errorf("the entry of %s in NOTICE does not carry a copyright line that %s states in the module cache: %q",
				m.path, m.version, line)
		}
	}
}

// TestTheCopyrightCheckCatchesAMissingLine holds the check itself, on a
// licence and a notice written here. A line the entry lacks is reported,
// in whichever of the module's files it stands. A line is looked for in the
// module's own entry only: the same words under another module do not
// count. A sentence that only uses the word is no copyright line.
func TestTheCopyrightCheckCatchesAMissingLine(t *testing.T) {
	const licence = "Two licences cover this module, with the additional\ncopyright starting in 2011.\n\n" +
		"Copyright (c) 2006-2010 A Writer\nCopyright (c) 2011-2019 A Company Ltd\n\n" +
		"The above copyright notice and this permission notice shall be included.\n" +
		"IN NO EVENT SHALL THE COPYRIGHT HOLDERS BE LIABLE.\n"
	const ownNotice = "Copyright 2011-2016 A Company Ltd.\n\nLicensed under a licence.\n"
	const notice = "The notices are given here.\n\n" +
		"example.test/first (MIT and Apache License 2.0)\n    Copyright (c) 2006-2010 A Writer\n    Copyright 2011-2016 A Company Ltd.\n\n" +
		"example.test/second (BSD-3-Clause)\n    Copyright (c) 2011-2019 A Company Ltd\n\n" +
		"The standard library (BSD-3-Clause, with a\npatent grant)\n    Copyright 2009 The Authors.\n"

	if got, want := copyrightLines(licence), []string{"Copyright (c) 2006-2010 A Writer", "Copyright (c) 2011-2019 A Company Ltd"}; !slices.Equal(got, want) {
		t.Errorf("copyright lines read = %q, want %q", got, want)
	}
	if got, want := noticeEntry(notice, "The standard library"), []string{"The standard library (BSD-3-Clause, with a", "patent grant)", "Copyright 2009 The Authors."}; !slices.Equal(got, want) {
		t.Errorf("entry read = %q, want %q", got, want)
	}
	if got, want := missingCopyrights(notice, "example.test/first", licence, ownNotice), []string{"Copyright (c) 2011-2019 A Company Ltd"}; !slices.Equal(got, want) {
		t.Errorf("missing from the first entry = %q, want %q: the line stands under another module only", got, want)
	}
	if got, want := missingCopyrights(notice, "example.test/second", licence, ownNotice), []string{"Copyright (c) 2006-2010 A Writer", "Copyright 2011-2016 A Company Ltd."}; !slices.Equal(got, want) {
		t.Errorf("missing from the second entry = %q, want %q", got, want)
	}
	if got := missingCopyrights(notice, "example.test/absent", licence); len(got) != 2 {
		t.Errorf("a module with no entry lacks every line; missing = %q", got)
	}
	if got := missingCopyrights(notice, "example.test/second", "Copyright (c) 2011-2019 A Company Ltd\n"); len(got) != 0 {
		t.Errorf("an entry that carries every line was faulted: %q", got)
	}
}
