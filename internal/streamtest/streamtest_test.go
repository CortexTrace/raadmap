package streamtest

import (
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strings"
	"testing"
)

// everyDirectWrite is a file that writes to a stream in each of the ways
// DirectWritesIn looks for, one to a function, with two functions that do
// not. A way of writing that is missing from it is a way nobody has shown
// the reading to catch.
const everyDirectWrite = `package sample

import (
	"bufio"
	"encoding/base32"
	"encoding/base64"
	"encoding/csv"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"os"
	"syscall"
	"text/tabwriter"

	"go.yaml.in/yaml/v3"

	out "fmt"
	enc "encoding/json"
)

var kept = os.Stderr

func handed(w io.Writer)    { fmt.Fprintf(w, "%s", "x") }
func handedLine(w io.Writer) { fmt.Fprintln(w, "x") }
func handedPlain(w io.Writer) { fmt.Fprint(w, "x") }
func printed()              { fmt.Print("x") }
func printedFormat()        { fmt.Printf("%s", "x") }
func printedLine()          { fmt.Println("x") }
func renamed()              { out.Println("x") }
func builtin()              { print("x") }
func builtinLine()          { println("x") }
func logged()               { log.Printf("%s", "x") }
func loggedFatal()          { log.Fatal("x") }
func logger()               { _ = log.Default() }
func stream()               { _ = os.Stdout }
func opened()               { _ = os.NewFile(2, "stderr") }
func system()               { _, _ = syscall.Write(syscall.Stderr, nil) }
func copied(w io.Writer)    { _, _ = io.Copy(w, nil) }
func asText(w io.Writer)    { _, _ = io.WriteString(w, "x") }
func method(w io.Writer)    { _, _ = w.Write(nil) }
func methodValue(w io.Writer) func([]byte) (int, error) { return w.Write }
func textMethod(w io.StringWriter) { _, _ = w.WriteString("x") }
func encoded(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }
func encodedLater(w io.Writer, v any) error { e := json.NewEncoder(w); e.SetIndent("", " "); return e.Encode(v) }
func encodedRenamed(w io.Writer, v any) error { return enc.NewEncoder(w).Encode(v) }
func marked(w io.Writer, v any) error { return xml.NewEncoder(w).Encode(v) }
func rows(w io.Writer)      { csv.NewWriter(w).Flush() }
func binary(w io.Writer, v any) error { return gob.NewEncoder(w).Encode(v) }
func hexed(w io.Writer)     { _ = hex.NewEncoder(w) }
func dumped(w io.Writer)    { _ = hex.Dumper(w) }
func sixtyFour(w io.Writer) { _ = base64.NewEncoder(base64.StdEncoding, w) }
func thirtyTwo(w io.Writer) { _ = base32.NewEncoder(base32.StdEncoding, w) }
func buffered(w io.Writer)  { _ = bufio.NewWriter(w).Flush() }
func bufferedSized(w io.Writer) { _ = bufio.NewWriterSize(w, 64).Flush() }
func bothWays(r io.Reader, w io.Writer) { _ = bufio.NewReadWriter(bufio.NewReader(r), nil) }
func columns(w io.Writer)   { _ = tabwriter.NewWriter(w, 0, 0, 1, ' ', 0).Flush() }
func several(w io.Writer)   { _ = io.MultiWriter(w) }
func asYAML(w io.Writer, v any) error { return yaml.NewEncoder(w).Encode(v) }

func formats() string       { return fmt.Sprintf("%s", "x") }
func reads() []string       { return os.Args }
func marshals(v any) ([]byte, error) { return json.Marshal(v) }
func marshalsYAML(v any) ([]byte, error) { return yaml.Marshal(v) }
func scans(r io.Reader) *bufio.Scanner { return bufio.NewScanner(r) }
func decodes(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }
`

// TestEveryWayOfWritingToAStreamIsCaught shows the reader of the source
// each way of writing to a stream and checks that it reports every one: the
// functions of fmt that write to a writer they are handed and those that
// write to standard output unasked, under any name the package is imported
// by; the two functions of the language; the standard logger; the streams
// of the process, by name, by number and through the system call; a copy
// into a writer; a method of a writer, called or handed on; and the making
// of a wrapper round a writer, which is how an encoder or a buffer comes to
// write to a stream through methods that do not name one (the JSON, XML,
// CSV, binary, hexadecimal and base-64 and base-32 encoders, the buffered
// writers, the column writer, the writer to several, and the encoder of the
// YAML module, whose import path ends with its major version). A function that
// only formats text, reads the command line, encodes a value into memory,
// or reads and decodes a stream is not reported.
func TestEveryWayOfWritingToAStreamIsCaught(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "sample.go", everyDirectWrite, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := DirectWritesIn("sample.go", file)
	want := []string{
		PackageLevel, "handed", "handedLine", "handedPlain", "printed", "printedFormat", "printedLine", "renamed",
		"builtin", "builtinLine", "logged", "loggedFatal", "logger", "stream", "opened", "system",
		"copied", "asText", "method", "methodValue", "textMethod",
		"encoded", "encodedLater", "encodedRenamed", "marked", "rows", "binary", "hexed", "dumped",
		"sixtyFour", "thirtyTwo", "buffered", "bufferedSized", "bothWays", "columns", "several", "asYAML",
	}
	for _, function := range want {
		if found["sample.go:"+function] == "" {
			t.Errorf("%s writes to a stream and was not reported", function)
		}
	}
	for _, function := range []string{"formats", "reads", "marshals", "marshalsYAML", "scans", "decodes"} {
		if what := found["sample.go:"+function]; what != "" {
			t.Errorf("%s writes to no stream and was reported for %s", function, what)
		}
	}
	if len(found) != len(want) {
		t.Errorf("%d function(s) reported, want %d: %v", len(found), len(want), slices.Sorted(maps.Keys(found)))
	}

	dotted, err := parser.ParseFile(token.NewFileSet(), "dotted.go", "package sample\n\nimport . \"fmt\"\n\nfunc bare() { Println(1) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if found := DirectWritesIn("dotted.go", dotted); found["dotted.go:"+PackageLevel] == "" {
		t.Errorf("a file that imports fmt without its name can print with no package named, and was not reported: %v", found)
	}
}

// TestCheckReportsWhatIsOffTheListAndWhatLeftIt holds Check to its three
// answers: a direct write nobody allowed, an allowed one that is gone, and
// a reading that found nothing where something was expected.
func TestCheckReportsWhatIsOffTheListAndWhatLeftIt(t *testing.T) {
	found := map[string]string{"a.go:prints": "fmt.Println", "b.go:encodes": "the method Write"}
	allowed := map[string]string{"b.go:encodes": "encodes every value", "c.go:gone": "once wrote"}
	faults := Check(found, allowed)
	if len(faults) != 2 || !strings.Contains(faults[0], "a.go:prints writes to a stream directly") ||
		!strings.Contains(faults[1], "c.go:gone is allowed to write directly and no longer does") {
		t.Errorf("faults = %q, want one for the write off the list and one for the entry that left it", faults)
	}
	if faults := Check(map[string]string{"b.go:encodes": "the method Write"}, map[string]string{"b.go:encodes": "encodes"}); len(faults) != 0 {
		t.Errorf("a package whose only direct write is allowed is reported: %q", faults)
	}
	if faults := Check(nil, allowed); len(faults) != 1 || !strings.Contains(faults[0], "reads nothing") {
		t.Errorf("a reading that found nothing: %q, want it reported as reading nothing", faults)
	}
}
