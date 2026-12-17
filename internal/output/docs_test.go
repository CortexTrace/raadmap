package output

import (
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// documentationPath is the page that documents every format, from this
// package's directory.
const documentationPath = "../../docs/OUTPUT.md"

// readDocumentation returns the documentation page.
func readDocumentation(t *testing.T) string {
	t.Helper()
	page, err := os.ReadFile(documentationPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}

// documentedTypes are the types whose JSON keys the page must name.
var documentedTypes = []reflect.Type{
	reflect.TypeFor[Record](),
	reflect.TypeFor[runLine](),
	reflect.TypeFor[RunInfo](),
	reflect.TypeFor[AnswerWait](),
	reflect.TypeFor[hostLine](),
	reflect.TypeFor[caveatLine](),
	reflect.TypeFor[Caveat](),
	reflect.TypeFor[Host](),
	reflect.TypeFor[Neighbour](),
	reflect.TypeFor[DeviceName](),
	reflect.TypeFor[Via](),
	reflect.TypeFor[Evidence](),
	reflect.TypeFor[SSHInfo](),
	reflect.TypeFor[HTTPInfo](),
	reflect.TypeFor[Vulnerability](),
	reflect.TypeFor[RuledOut](),
	reflect.TypeFor[tlsinfo.Info](),
	reflect.TypeFor[tlsinfo.Certificate](),
}

// tagName returns the name a struct tag gives a field: the part before the
// first comma.
func tagName(tag string) string {
	name, _, _ := strings.Cut(tag, ",")
	return name
}

// assertDocumented fails for each name the page does not show as code.
func assertDocumented(t *testing.T, page, kind string, names map[string]bool) {
	t.Helper()
	var missing []string
	for name := range names {
		if !strings.Contains(page, "`"+name+"`") {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%s does not document these %s: %s", documentationPath, kind, strings.Join(missing, ", "))
	}
}

func TestDocumentationNamesEveryJSONKey(t *testing.T) {
	keys := map[string]bool{}
	for _, typ := range documentedTypes {
		for i := range typ.NumField() {
			if name := tagName(typ.Field(i).Tag.Get("json")); name != "" {
				keys[name] = true
			}
		}
	}
	if len(keys) < 60 {
		t.Fatalf("only %d JSON keys found; the walk is broken", len(keys))
	}
	assertDocumented(t, readDocumentation(t), "JSON keys", keys)
}

func TestDocumentationNamesEveryXMLName(t *testing.T) {
	names := map[string]bool{xmlRootName: true}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := range typ.NumField() {
			field := typ.Field(i)
			if name := tagName(field.Tag.Get("xml")); name != "" && field.Name != "XMLName" {
				names[name] = true
			}
			walk(field.Type)
		}
	}
	walk(reflect.TypeFor[xmlRun]())
	if len(names) < 90 {
		t.Fatalf("only %d XML names found; the walk is broken", len(names))
	}
	assertDocumented(t, readDocumentation(t), "XML elements and attributes", names)
}

// textLabel matches a labelled line under a port in the text report, and
// textSection a section heading there.
var (
	textLabel   = regexp.MustCompile(`(?m)^(?: {4}| {6})([A-Z][A-Za-z -]*):(?: |$)`)
	textSection = regexp.MustCompile(`(?m)^ {4}([A-Z][A-Za-z ]*)(?: \(|$)`)
)

func TestDocumentationNamesEveryTextLabel(t *testing.T) {
	page := readDocumentation(t)
	text := textOf(t, fullReport(), TextOptions{Detail: DetailFull})
	labels := map[string]bool{}
	for _, pattern := range []*regexp.Regexp{textLabel, textSection} {
		for _, match := range pattern.FindAllStringSubmatch(text, -1) {
			labels[match[1]] = true
		}
	}
	if len(labels) < 25 {
		t.Fatalf("only %d labels found in the text report; the patterns are broken", len(labels))
	}
	var missing []string
	for label := range labels {
		if !strings.Contains(page, "`"+label) {
			missing = append(missing, label)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%s does not explain these lines of the text report: %s", documentationPath, strings.Join(missing, ", "))
	}
}
