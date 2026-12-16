package realnet

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// This file reads the source of the whole module and proves the two things
// the guard depends on now that it is switched on by hand:
//
//   - the tests of every package that can reach the real network switch it
//     on before they run, and
//   - nothing a released program is built from switches it on, or imports
//     the testing package.
//
// The source is read as text, every file whatever system it is built for,
// so a package that reaches the network on one system only is held too. The
// files read are the Go files of every folder the go command would build
// as a package of this module, tracked or not: a file that is compiled is a
// file that can reach the network.

// Where the module is and how its source is told apart.
const (
	// moduleRoot is the top of the module, from this folder.
	moduleRoot = "../.."
	// moduleFile names the module at its top.
	moduleFile = "go.mod"
	// moduleWord begins the line of moduleFile that gives the module's path.
	moduleWord = "module"
	// goSuffix and testSuffix end the names of source files and of test
	// files.
	goSuffix   = ".go"
	testSuffix = "_test.go"
	// fixturesFolder is a folder the go command never reads as a package.
	fixturesFolder = "testdata"
	// hiddenMarks begin the name of a folder the go command passes over.
	hiddenMarks = "._"
	// programPackage is the name of a package that is built into a program.
	programPackage = "main"
	// notBuilt is the line that keeps a file out of every build: a
	// generator kept beside the package it writes for.
	notBuilt = "//go:build ignore"
	// testingPackage is the package of the standard library that only a
	// test may import, and testingFolder begins the path of its helpers.
	testingPackage = "testing"
	testingFolder  = "testing/"
	// guardFunction switches the guard on, and the two functions below it
	// run before the tests of a package: where a test file may call it.
	guardFunction = "Guard"
	initFunction  = "init"
	mainOfTests   = "TestMain"
)

// sourcePackage is what the source of one folder says about its package.
type sourcePackage struct {
	// folder is where it is, from the top of the module.
	folder string
	// program reports whether its files, tests left out, are built into a
	// program.
	program bool
	// imports are the packages those files import, and testImports the
	// packages its test files import.
	imports, testImports []string
	// hasTests reports whether it has a test file.
	hasTests bool
	// guardOn reports whether a test file switches the guard on before
	// the tests run.
	guardOn bool
	// guardInProgram names the files, tests left out, that call Guard.
	guardInProgram []string
}

// modulePath reads the path of the module from its go.mod file.
func modulePath(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(moduleRoot, moduleFile))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(text)) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == moduleWord {
			return fields[1]
		}
	}
	t.Fatalf("%s names no module", moduleFile)
	return ""
}

// readModule reads every package of the module from its source and returns
// them by import path, with the import path of this package.
func readModule(t *testing.T) (packages map[string]*sourcePackage, guardPath string) {
	t.Helper()
	module := modulePath(t)
	guardPath = module + "/internal/realnet"
	packages = make(map[string]*sourcePackage)
	err := filepath.WalkDir(moduleRoot, func(file string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && file != moduleRoot && notOfThisModule(file, entry.Name()):
			return filepath.SkipDir
		case entry.IsDir() || !strings.HasSuffix(entry.Name(), goSuffix):
			return nil
		}
		folder, err := filepath.Rel(moduleRoot, filepath.Dir(file))
		if err != nil {
			return err
		}
		folder = filepath.ToSlash(folder)
		importPath := path.Join(module, folder)
		if packages[importPath] == nil {
			packages[importPath] = &sourcePackage{folder: folder}
		}
		return packages[importPath].read(file, importPath == guardPath, guardPath)
	})
	if err != nil {
		t.Fatalf("the source of the module could not be read: %v", err)
	}
	return packages, guardPath
}

// notOfThisModule reports whether the go command leaves a folder out of this
// module: a folder of fixtures, one whose name begins with a full stop or an
// underscore, and the top of another module.
func notOfThisModule(folder, name string) bool {
	if name == fixturesFolder || strings.ContainsAny(name[:1], hiddenMarks) {
		return true
	}
	_, err := os.Stat(filepath.Join(folder, moduleFile))
	return err == nil
}

// read adds what one source file says to its package. own reports that the
// package is this one, whose files call Guard by its bare name.
func (p *sourcePackage) read(file string, own bool, guardPath string) error {
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
	if err != nil {
		return err
	}
	if neverBuilt(parsed) {
		return nil
	}
	imported, guardName := importsOf(parsed, guardPath)
	if own {
		guardName = ""
	}
	if strings.HasSuffix(file, testSuffix) {
		p.hasTests = true
		p.testImports = append(p.testImports, imported...)
		p.guardOn = p.guardOn || callsGuardBeforeTests(parsed, guardName, own)
		return nil
	}
	p.imports = append(p.imports, imported...)
	p.program = p.program || parsed.Name.Name == programPackage
	if callsGuard(parsed, guardName, own) {
		p.guardInProgram = append(p.guardInProgram, filepath.Base(file))
	}
	return nil
}

// neverBuilt reports whether a file carries the line that keeps it out of
// every build.
func neverBuilt(file *ast.File) bool {
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if comment.Pos() < file.Package && strings.TrimSpace(comment.Text) == notBuilt {
				return true
			}
		}
	}
	return false
}

// importsOf returns the packages a file imports and the name it calls this
// package by, which is "" when it does not import it.
func importsOf(file *ast.File, guardPath string) (imported []string, guardName string) {
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		imported = append(imported, importPath)
		if importPath == guardPath {
			guardName = path.Base(guardPath)
			if spec.Name != nil {
				guardName = spec.Name.Name
			}
		}
	}
	return imported, guardName
}

// callsGuard reports whether any code of a node calls Guard: by the name
// the file calls this package (guardName), or by its bare name in this
// package's own files (own).
func callsGuard(node ast.Node, guardName string, own bool) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch called := call.Fun.(type) {
		case *ast.Ident:
			found = found || (own && called.Name == guardFunction)
		case *ast.SelectorExpr:
			pkg, ok := called.X.(*ast.Ident)
			found = found || (ok && guardName != "" && pkg.Name == guardName && called.Sel.Name == guardFunction)
		}
		return true
	})
	return found
}

// callsGuardBeforeTests reports whether a test file calls Guard where it
// takes effect before any test: in an init function or in TestMain.
func callsGuardBeforeTests(file *ast.File, guardName string, own bool) bool {
	for _, decl := range file.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Recv != nil || function.Body == nil {
			continue
		}
		if name := function.Name.Name; (name == initFunction || name == mainOfTests) && callsGuard(function.Body, guardName, own) {
			return true
		}
	}
	return false
}

// builtWith returns the packages of the module a package is built with: the
// package and everything its files, tests left out, import in turn. The
// packages are found by their import paths; one from outside the module is
// not followed.
func builtWith(packages map[string]*sourcePackage, start string) []string {
	var found []string
	var follow func(importPath string)
	follow = func(importPath string) {
		if packages[importPath] == nil || slices.Contains(found, importPath) {
			return
		}
		found = append(found, importPath)
		for _, next := range packages[importPath].imports {
			follow(next)
		}
	}
	follow(start)
	return found
}

// testsCanReach reports whether the tests of a package are built with the
// guard's package, and so with code that can use the real network: through
// the package's own imports or through those of its test files.
func testsCanReach(packages map[string]*sourcePackage, importPath, guardPath string) bool {
	starts := append([]string{importPath}, packages[importPath].testImports...)
	for _, start := range starts {
		if slices.Contains(builtWith(packages, start), guardPath) {
			return true
		}
	}
	return false
}

// TestEveryPackageThatCanReachTheNetworkHasTheGuardOn reads the source of
// the module and fails for a package whose tests are built with code that
// can use the real network and that does not switch the guard on before
// they run. The packages are found by reading, never from a list, so a
// package added tomorrow is held like the rest.
func TestEveryPackageThatCanReachTheNetworkHasTheGuardOn(t *testing.T) {
	packages, guardPath := readModule(t)
	held := 0
	for _, importPath := range slices.Sorted(maps.Keys(packages)) {
		p := packages[importPath]
		if !p.hasTests || !testsCanReach(packages, importPath, guardPath) {
			continue
		}
		held++
		if !p.guardOn {
			t.Errorf("the tests of %s are built with code that can use the real network, and no test file of the package switches the guard on. "+
				"Add a test file with: func init() { realnet.Guard() }", p.folder)
		}
	}
	// The scan, local network discovery, the lookup of names, the target
	// parser and the two downloaders each ask the guard, and the command is
	// built from all six.
	if held < 7 {
		t.Fatalf("only %d package(s) were found whose tests can reach the network: this test reads too little", held)
	}
	if !Guarded() {
		t.Error("the guard is off in the tests of its own package")
	}
}

// TestNoProgramIsBuiltWithTheTestingPackageOrTheGuardOn reads the source of
// every program of the module and of every package it is built with, and
// fails where a file of one, tests left out, imports the testing package
// or calls Guard. A released program therefore carries no test code, and
// reaches whatever it was told to reach.
func TestNoProgramIsBuiltWithTheTestingPackageOrTheGuardOn(t *testing.T) {
	packages, _ := readModule(t)
	programs := 0
	for _, importPath := range slices.Sorted(maps.Keys(packages)) {
		if !packages[importPath].program {
			continue
		}
		programs++
		for _, part := range builtWith(packages, importPath) {
			for _, imported := range packages[part].imports {
				if imported == testingPackage || strings.HasPrefix(imported, testingFolder) {
					t.Errorf("the program in %s is built with %s, which imports %s outside its tests", packages[importPath].folder, packages[part].folder, imported)
				}
			}
			for _, file := range packages[part].guardInProgram {
				t.Errorf("the program in %s is built with %s, where %s switches the guard on outside a test", packages[importPath].folder, packages[part].folder, file)
			}
		}
	}
	if programs < 2 {
		t.Fatalf("%d program(s) were found in the module, want the scanner and the collector at least: this test reads too little", programs)
	}
}

// TestTheReadingOfTheSourceCatchesAMissingGuard holds the reading itself,
// on source written here: a test file that calls Guard in an init function
// or in TestMain switches the guard on, under whatever name it imports the
// package by, and one that calls it inside a test, or not at all, does not.
func TestTheReadingOfTheSourceCatchesAMissingGuard(t *testing.T) {
	const guardPath = "example.test/scanner/internal/realnet"
	for what, c := range map[string]struct {
		source string
		want   bool
	}{
		"an init function":           {"package a\nimport \"example.test/scanner/internal/realnet\"\nfunc init() { realnet.Guard() }\n", true},
		"TestMain":                   {"package a\nimport (\n\"os\"\n\"testing\"\n\"example.test/scanner/internal/realnet\"\n)\nfunc TestMain(m *testing.M) { realnet.Guard(); os.Exit(m.Run()) }\n", true},
		"another name for the guard": {"package a\nimport guard \"example.test/scanner/internal/realnet\"\nfunc init() { guard.Guard() }\n", true},
		"a call inside one test":     {"package a\nimport (\n\"testing\"\n\"example.test/scanner/internal/realnet\"\n)\nfunc TestOne(t *testing.T) { realnet.Guard() }\n", false},
		"no call at all":             {"package a\nimport \"example.test/scanner/internal/realnet\"\nvar _ = realnet.Guarded\n", false},
		"another package's Guard":    {"package a\nimport \"example.test/other/realnet\"\nfunc init() { realnet.Guard() }\n", false},
		"a method named init":        {"package a\nimport \"example.test/scanner/internal/realnet\"\ntype x struct{}\nfunc (x) init() { realnet.Guard() }\n", false},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "a_test.go", c.source, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		_, guardName := importsOf(file, guardPath)
		if got := callsGuardBeforeTests(file, guardName, false); got != c.want {
			t.Errorf("%s: the guard is read as on = %t, want %t", what, got, c.want)
		}
	}
	ignored, err := parser.ParseFile(token.NewFileSet(), "gen.go", "//go:build ignore\n\npackage main\n", parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	if !neverBuilt(ignored) {
		t.Error("a file kept out of every build was read as part of its package")
	}
}
