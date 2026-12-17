package colour

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// repositoryRoot is the top of the repository, from this package.
const repositoryRoot = "../.."

// painters are the functions that may call Palette.Paint, by file and
// name, each with what makes its text safe before it is painted. They are
// the two writers of everything RaadMap prints on a terminal.
var painters = map[string]string{
	"internal/output/text_printer.go:parts":     "the writer of the readable report; it paints a piece after output.Printable has written out every escape character in it",
	"internal/terminal/terminal.go:WriteStyled": "the writer of every other line; it paints a line after output.Printable",
	"internal/terminal/terminal.go:WriteOpened": "the same writer; it paints a word of RaadMap's own that the line, made safe by output.Printable, was found to begin with",
	"internal/terminal/terminal.go:WriteParts":  "the same writer; it paints each piece of a line after output.Printable",
}

// TestOnlyTheTwoWritersPaint reads every Go file of the repository, tests
// left out, and fails when a function that is not one of the writers
// calls Paint. A sequence is added in one place for each writer, after the
// text is made safe; a call anywhere else could paint text that was not.
func TestOnlyTheTwoWritersPaint(t *testing.T) {
	found := map[string]bool{}
	err := filepath.WalkDir(repositoryRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name != ".." && strings.HasPrefix(name, ".") && path != repositoryRoot {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(repositoryRoot, path)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Paint" {
					found[filepath.ToSlash(name)+":"+function.Name.Name] = true
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for where := range found {
		if _, allowed := painters[where]; !allowed {
			t.Errorf("%s calls Paint; only the writers may, after they have made the text safe", where)
		}
	}
	var missing []string
	for where := range painters {
		if !found[where] {
			missing = append(missing, where)
		}
	}
	slices.Sort(missing)
	for _, where := range missing {
		t.Errorf("%s no longer calls Paint; take it off the list", where)
	}
}
