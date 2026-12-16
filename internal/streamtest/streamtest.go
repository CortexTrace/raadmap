// Package streamtest holds, for the tests of the packages that print, the
// reading of a package's source that finds every write to a stream.
//
// Every line a command prints leaves through one writer, which makes it
// safe for a terminal (internal/terminal). A line written beside that
// writer would be safe only for as long as its author knew which of its
// words RaadMap did not write: the name of an interface in a note, say,
// would be printed raw. So a test in each package that prints reads its
// own source through this package: every way of writing to a stream is
// looked for, and each one found must be on a short list the test keeps,
// with its reason.
//
// The package reads Go source and nothing else. It is used by tests only.
package streamtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// anyName stands, in directWriters, for every name of a package.
const anyName = "*"

// directWriters are the names of the standard library that write to a
// stream of the process, or to a writer they are handed, or that name such
// a stream, by the import path of their package.
var directWriters = map[string][]string{
	// The first three write to a writer they are handed; the last three
	// write to standard output without being handed anything.
	"fmt": {"Fprint", "Fprintf", "Fprintln", "Print", "Printf", "Println"},
	"io":  {"WriteString", "Copy", "CopyN", "CopyBuffer", "MultiWriter"},
	// The streams of the process, and the way to open one by its number.
	"os":      {"Stdout", "Stderr", "NewFile"},
	"syscall": {"Stdout", "Stderr", "Write"},
	// Everything in log writes to standard error through its standard
	// logger, or makes or redirects a logger.
	"log": {anyName},
	// The wrappers: each is handed a writer and writes to it later,
	// through methods of its own that say nothing of a stream (Encode,
	// Flush). An encoder wrapped round a stream of the process writes
	// every value it is given past the one writer, and its own escaping
	// is not the terminal's rule: the JSON encoder leaves a character
	// that reorders text, and a control character above ASCII, as they
	// are. So the making of a wrapper is the direct write, whatever it
	// is wrapped round; one made round a buffer in memory goes on the
	// package's list with that reason.
	"encoding/json":   {"NewEncoder"},
	"encoding/xml":    {"NewEncoder"},
	"encoding/csv":    {"NewWriter"},
	"encoding/gob":    {"NewEncoder"},
	"encoding/hex":    {"NewEncoder", "Dumper"},
	"encoding/base64": {"NewEncoder"},
	"encoding/base32": {"NewEncoder"},
	"bufio":           {"NewWriter", "NewWriterSize", "NewReadWriter"},
	"text/tabwriter":  {"NewWriter"},
	// The encoder of the YAML module is such a wrapper too, and it also
	// leaves a character that reorders text as it is.
	"go.yaml.in/yaml/v3": {"NewEncoder"},
}

// printingBuiltins are the functions of the language that write to
// standard error with no package named at all.
var printingBuiltins = []string{"print", "println"}

// writerMethods are the methods through which a writer is written to. A
// call of one on anything is a direct write: on a stream the function was
// handed, or on a writer wrapped around one.
var writerMethods = []string{"Write", "WriteString", "WriteByte", "WriteRune", "ReadFrom"}

// PackageLevel names, in a finding, the code of a file that is in no
// function: the value a variable is declared with.
const PackageLevel = "(package level)"

// Suffixes of the files of a package.
const (
	goSuffix   = ".go"
	testSuffix = "_test.go"
)

// DirectWrites reads the Go files of a directory, its tests left out, and
// returns every direct write to a stream: for each function that makes one,
// and for the code outside every function, the first it makes, by
// "file:function" (the function's name alone, also for a method).
func DirectWrites(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	found := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, goSuffix) || strings.HasSuffix(name, testSuffix) {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		maps.Copy(found, DirectWritesIn(name, file))
	}
	return found, nil
}

// Check holds the direct writes found in a package to the list of those it
// is allowed, each with the reason it is safe, and returns what is wrong,
// one line for each fault: a direct write that is not on the list, and an
// entry of the list that no longer writes. It also reports a reading that
// found nothing at all, when the list expects something: such a reading
// read nothing.
func Check(found, allowed map[string]string) []string {
	var faults []string
	if len(found) == 0 && len(allowed) > 0 {
		return []string{"no direct write was found at all, not even the allowed ones: this test reads nothing"}
	}
	for _, where := range slices.Sorted(maps.Keys(found)) {
		if _, ok := allowed[where]; !ok {
			faults = append(faults, fmt.Sprintf("%s writes to a stream directly (%s) and not through the one writer (internal/terminal), "+
				"so what it prints is not made safe for a terminal", where, found[where]))
		}
	}
	for _, where := range slices.Sorted(maps.Keys(allowed)) {
		if _, still := found[where]; !still {
			faults = append(faults, fmt.Sprintf("%s is allowed to write directly and no longer does; take it off the list", where))
		}
	}
	return faults
}

// DirectWritesIn returns the direct writes of one file: for each function
// that makes one, and for the code outside every function, the first it
// makes, by "file:function".
func DirectWritesIn(name string, file *ast.File) map[string]string {
	imports := importsOf(file)
	found := make(map[string]string)
	for local, importPath := range imports {
		if local == "." && directWriters[importPath] != nil {
			found[name+":"+PackageLevel] = "imports " + importPath + " without its name"
		}
	}
	for _, decl := range file.Decls {
		where := name + ":" + PackageLevel
		if fn, ok := decl.(*ast.FuncDecl); ok {
			where = name + ":" + fn.Name.Name
		}
		ast.Inspect(decl, func(node ast.Node) bool {
			if what := directWrite(node, imports); what != "" && found[where] == "" {
				found[where] = what
			}
			return true
		})
	}
	return found
}

// importsOf returns the packages a file imports, by the name the file
// calls each: the name it gives the import, or the package's own name.
func importsOf(file *ast.File) map[string]string {
	imports := make(map[string]string)
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		local := packageName(importPath)
		if spec.Name != nil {
			local = spec.Name.Name
		}
		imports[local] = importPath
	}
	return imports
}

// majorVersion matches the last part of an import path that only says
// which major version of a module it is: "v3" in "go.yaml.in/yaml/v3".
var majorVersion = regexp.MustCompile(`^v[0-9]+$`)

// packageName returns the name a file calls a package by when it gives the
// import no name: the last part of the path, or the part before it when the
// last only says the major version of the module.
func packageName(importPath string) string {
	if last := path.Base(importPath); !majorVersion.MatchString(last) {
		return last
	}
	return path.Base(path.Dir(importPath))
}

// directWrite says how a node of the source writes to a stream past the
// one writer, or returns "" when it does not: it names one of the
// directWriters (a function that writes, a stream, or the making of a
// wrapper round a writer), calls one of the printingBuiltins, or names a
// method a writer is written through.
func directWrite(node ast.Node, imports map[string]string) string {
	switch n := node.(type) {
	case *ast.CallExpr:
		if called, ok := n.Fun.(*ast.Ident); ok && slices.Contains(printingBuiltins, called.Name) {
			return called.Name
		}
	case *ast.SelectorExpr:
		if pkg, ok := n.X.(*ast.Ident); ok && imports[pkg.Name] != "" {
			names := directWriters[imports[pkg.Name]]
			if slices.Contains(names, n.Sel.Name) || slices.Contains(names, anyName) {
				return imports[pkg.Name] + "." + n.Sel.Name
			}
			return ""
		}
		if slices.Contains(writerMethods, n.Sel.Name) {
			return "the method " + n.Sel.Name
		}
	}
	return ""
}
