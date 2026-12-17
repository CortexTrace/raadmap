package doclab

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// This file holds the kinds of input a page may show in a block that is not
// an example (blocks.go), and the check each must pass. A check asks one
// question: is the block what its fence says it is? Program output is none
// of these kinds, so output written by hand does not pass for one by
// borrowing its name.

// inputKind is one kind of input a block may hold.
type inputKind struct {
	// holds says what a block of the kind holds, for a refusal.
	holds string
	// check returns why the lines of a block are not of the kind, or nil.
	check func(body []string) error
}

// inputKinds are the kinds of input, by the word after the opening fence.
var inputKinds = map[string]inputKind{
	"sh": {holds: "commands a reader types", check: commands(programs)},
	// A block of commands for PowerShell, the shell of Windows. It is
	// checked like any other block of commands, against the programs a
	// reader runs there.
	"powershell": {holds: "commands a reader types in PowerShell", check: commands(powerShellPrograms)},
	"synopsis":   {holds: "the forms of the command line", check: commands(synopsisPrograms)},
	"yaml":       {holds: "a YAML file a person writes", check: yamlFile},
	"go":         {holds: "Go source", check: goSource},
}

// inputKindNames lists the kinds of input for a refusal: "go, powershell,
// sh, synopsis or yaml".
func inputKindNames() string {
	names := slices.Sorted(maps.Keys(inputKinds))
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// programs are the programs the pages tell a reader to run. A line of a
// block of commands begins with one of them; a line that begins with
// anything else is taken for output. Add a program here when a page first
// tells a reader to run it.
var programs = map[string]bool{
	"raadmap":   true,
	"./raadmap": true,
	"go":        true,
	"gofmt":     true,
	"curl":      true,
	"awk":       true,
	"grep":      true,
	// The two below are run by a developer who repeats the Linux runs of
	// local network discovery: the container the suite is run in, and the
	// tool that makes the interface one of its tests needs.
	"docker": true,
	"ip":     true,
	// The three below are run by a contributor who fetches the source and
	// by a maintainer who tags and checksums a release.
	"git":    true,
	"cd":     true,
	"shasum": true,
	// The one below turns an XML report into a page with RaadMap's
	// stylesheet (docs/OUTPUT.md).
	"xsltproc": true,
	// The checksum tool of Linux, which stands where macOS has shasum.
	"sha256sum": true,
	// PowerShell, which runs the test of the Windows install script on
	// any system.
	"pwsh": true,
	// The ones below are run by a person who installs a release, checks
	// it, or reads the manual it installs, and by a maintainer who builds
	// one. "raad" is the program's own short name.
	"raad":       true,
	"sudo":       true,
	"sh":         true,
	"brew":       true,
	"tar":        true,
	"man":        true,
	"ssh-keygen": true,
	"goreleaser": true,
	"export":     true,
	// The three below are run by a person who checks a download on a
	// system too old to check its signature, and who copies the fish
	// completions to a folder of their own.
	"echo":  true,
	"mkdir": true,
	"cp":    true,
}

// powerShellPrograms are the programs and commands the pages tell a reader
// to run in PowerShell on Windows.
var powerShellPrograms = map[string]bool{
	"raadmap":        true,
	"raad":           true,
	"irm":            true,
	"scoop":          true,
	"ssh-keygen":     true,
	"cmd":            true,
	"Get-FileHash":   true,
	"Expand-Archive": true,
	"Add-Content":    true,
	"New-Item":       true,
	// A line that compares a checksum begins with the command in
	// brackets, so that one property of its answer is taken.
	"(Get-FileHash": true,
	// The call operator, which runs a program named by its path.
	"&": true,
}

// synopsisPrograms is the one program whose command line a synopsis gives.
var synopsisPrograms = map[string]bool{"raadmap": true}

// What a block of commands is read by.
const (
	// commentStart begins a line that explains the command under it.
	commentStart = "#"
	// continuation ends a line whose command goes on with the next.
	continuation = `\`
)

// assignment matches a variable set for one command, which stands before
// the program: "NVD_API_KEY=your-key raadmap vuln update".
var assignment = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=`)

// commands returns the check of a block of commands. Every line must be
// blank, a comment, a command that begins with one of the programs, or the
// rest of a command the line before continues. The block must hold at
// least one command, and every comment must have a command under it: a
// comment explains the command on the line after it, so a block cannot
// close with lines of output written as comments.
//
// Two things are not checked, and are known limits: the words of a
// comment, and the lines a command continues onto, which hold whatever its
// arguments are.
func commands(programs map[string]bool) func(body []string) error {
	return func(body []string) error {
		found := 0
		// continued reports that the line before ended with continuation.
		continued := false
		// comment is the number of the first line of the comment that is
		// waiting for its command, and stranded that of the first comment
		// no command came under. Each is 0 when there is none.
		comment, stranded := 0, 0
		for i, line := range body {
			words := strings.Fields(line)
			switch {
			case continued:
				continued = goesOn(line)
			case len(words) == 0:
				stranded, comment = firstOf(stranded, comment), 0
			case strings.HasPrefix(words[0], commentStart):
				comment = firstOf(comment, i+1)
			default:
				if program := programOf(words); !programs[program] {
					return fmt.Errorf("line %d of the block begins with %q, which is not a program these pages run (%s)",
						i+1, program, strings.Join(slices.Sorted(maps.Keys(programs)), ", "))
				}
				found++
				comment, continued = 0, goesOn(line)
			}
		}
		stranded = firstOf(stranded, comment)
		switch {
		case found == 0:
			return errors.New("it holds no command")
		case stranded != 0:
			return fmt.Errorf("line %d of the block is a comment with no command under it; "+
				"a comment explains the command on the line after it", stranded)
		}
		return nil
	}
}

// goesOn reports whether a command goes on with the next line.
func goesOn(line string) bool {
	return strings.HasSuffix(strings.TrimSpace(line), continuation)
}

// firstOf returns the first of two line numbers that is set: a, or b when
// a is 0.
func firstOf(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

// programOf returns the program a command runs: its first word after any
// variables set for it. A line of nothing but variables runs none.
func programOf(words []string) string {
	for _, word := range words {
		if !assignment.MatchString(word) {
			return word
		}
	}
	return ""
}

// yamlFile checks that a block is YAML that holds a mapping or a list, as
// every file of the database does. A line of plain words is YAML too, a
// single value, and that is what a report written by hand would be read as,
// so a single value does not pass.
func yamlFile(body []string) error {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(strings.Join(body, "\n")), &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		return errors.New("it is empty")
	}
	if kind := document.Content[0].Kind; kind != yaml.MappingNode && kind != yaml.SequenceNode {
		return errors.New("it is a single value, not a mapping or a list")
	}
	return nil
}

// The Go source a block is tried as: a whole file's declarations, or the
// statements of one function.
const (
	goFileStart     = "package page\n"
	goFunctionStart = goFileStart + "func block() {\n"
	goFunctionEnd   = "\n}\n"
)

// goSource checks that a block is Go: declarations, or statements as they
// stand inside a function. It is only parsed, never compiled, so a block
// may name what it does not declare.
func goSource(body []string) error {
	source := strings.Join(body, "\n")
	if strings.TrimSpace(source) == "" {
		return errors.New("it is empty")
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "", goFileStart+source, 0); err == nil {
		return nil
	}
	_, err := parser.ParseFile(token.NewFileSet(), "", goFunctionStart+source+goFunctionEnd, 0)
	return err
}
