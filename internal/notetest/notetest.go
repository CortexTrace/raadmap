// Package notetest holds, for the tests of the packages that word notes,
// the one rule about how a note begins: with a word of RaadMap's own, and
// never with a value.
//
// A note is printed on a line of its own, where its first word is given a
// capital letter (output.StartOfLine). A note that began with a value (an
// address, a name, a number, an option) would have that value in the place
// of a first word. So the words of every note and of every caveat are kept
// as named constants, and a test in each package that words them reads its
// own source through this package and checks two things: every sentence of
// every such constant begins with a word, and a note is added to a plan or
// a report from such a constant and in no other way.
//
// What the first word of a sentence is, this package and output.StartOfLine
// take from one place (internal/firstword): the sentence up to its first
// space. A beginning that passes here is therefore one that is printed with
// a capital, and never one that the line takes for a value and leaves as it
// is.
//
// The package reads Go source and nothing else. It is used by tests only.
package notetest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/firstword"
)

const (
	// sentenceBreak parts two sentences of one format.
	sentenceBreak = ". "
	// verbMark begins a formatting verb, which stands for a value.
	verbMark = "%"
	// insideWord are the marks a word may carry between its letters, as
	// "Known-exploited" and "RaadMap's" do.
	insideWord = "-'"
	// notesField is the field of a plan and of a report that holds notes.
	notesField = "Notes"
	// goSuffix and testSuffix tell a Go file, and a test among them.
	goSuffix   = ".go"
	testSuffix = "_test.go"
)

// CheckFormat returns an error when a sentence of a note's format does not
// begin with a word: when it begins with a formatting verb, which stands
// for a value, or with an option, a number, a quotation mark or a space. A
// format holds one sentence or several, each but the last ended by a full
// stop and a space.
//
// The first word of a sentence is read as the line that prints the note
// reads it (firstword.Of): from where the sentence begins up to the next
// space, with whatever mark follows its letters. So a beginning such as
// "However, " or "Done. " is refused like a value: its first word carries a
// mark, and the line would leave it as it is.
func CheckFormat(format string) error {
	rest := format
	for {
		sentence, after, more := strings.Cut(rest, sentenceBreak)
		if first := firstword.Of(rest); !isWord(first) {
			return fmt.Errorf("the sentence %q begins with %q, which is not a word: a note begins with a word of RaadMap's own, never with a value", sentence, first)
		}
		if !more {
			return nil
		}
		rest = after
	}
}

// isWord reports whether text can stand first in a sentence of a note. It
// begins with a letter and holds letters and digits, with a hyphen or an
// apostrophe between them at most, and no mark after them. A formatting
// verb is no part of a word.
//
// A word that begins with a small letter must be small letters and nothing
// else ("the", but not "macOS" or "well-known"). That is the one kind of
// word a line gives its capital to (firstword.IsSmall); any other would be
// printed with the small letter it was worded with.
func isWord(text string) bool {
	if text == "" || strings.Contains(text, verbMark) {
		return false
	}
	for i, r := range text {
		switch {
		case unicode.IsLetter(r):
		case i > 0 && (unicode.IsDigit(r) || strings.ContainsRune(insideWord, r)):
		default:
			return false
		}
	}
	first, _ := utf8.DecodeRuneInString(text)
	return !unicode.IsLower(first) || firstword.IsSmall(text)
}

// Constants returns the string constants a Go file declares at its top
// level, by name. A constant made of string literals joined with + is
// given whole. One that is not a string, or is made of anything else, is
// left out.
func Constants(path string) (map[string]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	found := make(map[string]string)
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			value := spec.(*ast.ValueSpec)
			for i, name := range value.Names {
				if i >= len(value.Values) {
					continue
				}
				if text, ok := stringValue(value.Values[i]); ok {
					found[name.Name] = text
				}
			}
		}
	}
	return found, nil
}

// stringValue returns the text of an expression made of string literals
// joined with +, and whether the expression is one.
func stringValue(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(e.Value)
		return text, err == nil
	case *ast.BinaryExpr:
		left, leftOK := stringValue(e.X)
		right, rightOK := stringValue(e.Y)
		return left + right, e.Op == token.ADD && leftOK && rightOK
	case *ast.ParenExpr:
		return stringValue(e.X)
	}
	return "", false
}

// CheckConstants checks every constant of formats with CheckFormat and
// returns what is wrong, one line for each fault, in the order of the
// names. A constant that is empty is a fault too: it words nothing.
func CheckConstants(formats map[string]string) []string {
	var faults []string
	for _, name := range slices.Sorted(maps.Keys(formats)) {
		if err := CheckFormat(strings.TrimSpace(formats[name])); err != nil {
			faults = append(faults, name+": "+err.Error())
		}
	}
	return faults
}

// Sink is one place in a package's source where a note is added.
type Sink struct {
	// Where is the file and line, for a message.
	Where string
	// Function is the function the place is in.
	Function string
	// Format names what the note is worded from: the constant handed to
	// the method that adds it, as "noMakersNote" or "vuln.NVDNotice". It
	// is empty when the note is worded from anything but a named constant
	// (a literal, a variable, a call), and when the place writes the notes
	// field itself, without that method.
	Format string
}

// Sinks lists every place in the Go files of a directory, its tests left
// out, where a note is added: each call of a method named in adders, whose
// first argument is the format of the note, and each place that sets the
// field Notes itself.
func Sinks(dir string, adders ...string) ([]Sink, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var sinks []Sink
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, goSuffix) || strings.HasSuffix(name, testSuffix) {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, sinksOf(fset, file, adders)...)
	}
	return sinks, nil
}

// sinksOf lists the sinks of one file.
func sinksOf(fset *token.FileSet, file *ast.File, adders []string) []Sink {
	var sinks []Sink
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			format, found := sinkAt(node, adders)
			if found {
				position := fset.Position(node.Pos())
				sinks = append(sinks, Sink{
					Where:    fmt.Sprintf("%s:%d", filepath.Base(position.Filename), position.Line),
					Function: fn.Name.Name,
					Format:   format,
				})
			}
			return true
		})
	}
	return sinks
}

// sinkAt reports whether a node of the source adds a note, and the name of
// the constant it is worded from when it has one.
func sinkAt(node ast.Node, adders []string) (format string, found bool) {
	switch n := node.(type) {
	case *ast.CallExpr:
		method, ok := n.Fun.(*ast.SelectorExpr)
		if !ok || !slices.Contains(adders, method.Sel.Name) || len(n.Args) == 0 {
			return "", false
		}
		return constantName(n.Args[0]), true
	case *ast.AssignStmt:
		for _, target := range n.Lhs {
			if field, ok := target.(*ast.SelectorExpr); ok && field.Sel.Name == notesField {
				return "", true
			}
		}
	case *ast.KeyValueExpr:
		if key, ok := n.Key.(*ast.Ident); ok && key.Name == notesField {
			return "", true
		}
	}
	return "", false
}

// constantName returns the name an expression gives, when it is a name and
// nothing more: "noMakersNote", or "vuln.NVDNotice" for a name of another
// package. Anything else gives "".
func constantName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok {
			return pkg.Name + "." + e.Sel.Name
		}
	}
	return ""
}

// CheckSinks returns what is wrong with the places where a package adds a
// note, one line for each fault: a note worded from anything but a constant
// of formats, or the notes field set by a function that is not one of
// writers. The writers are the methods that add a note, which are the only
// functions that may touch the field.
func CheckSinks(sinks []Sink, formats map[string]string, writers ...string) []string {
	var faults []string
	for _, sink := range sinks {
		if sink.Format == "" && slices.Contains(writers, sink.Function) {
			continue
		}
		if _, known := formats[sink.Format]; !known {
			faults = append(faults, fmt.Sprintf("%s (%s) adds a note that is not worded from one of the named formats, so no test reads how it begins",
				sink.Where, sink.Function))
		}
	}
	return faults
}

// Unused returns the names of the formats that no sink words a note from,
// in order. A format that nothing adds is a sentence nobody reads: it
// should go, not stay to be checked.
func Unused(sinks []Sink, formats map[string]string) []string {
	used := make(map[string]bool, len(sinks))
	for _, sink := range sinks {
		used[sink.Format] = true
	}
	var unused []string
	for _, name := range slices.Sorted(maps.Keys(formats)) {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	return unused
}
