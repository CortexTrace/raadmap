package manual

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"unicode"

	"github.com/cortextrace/raadmap/internal/cli"
)

// A copy of the manual page is kept in the repository, because the
// packages and the release archives carry it as a file. The tests below
// fail when that copy is not what the option table gives today, so an
// option cannot be added, renamed or described anew without the manual
// following. Rewrite the copy with:
//
//	RAADMAP_UPDATE_PACKAGING=1 go test ./internal/manual ./internal/completion

// Where the kept copy is, and the variable that rewrites it.
const (
	keptPage  = "../../packaging/man/raadmap.1"
	updateEnv = "RAADMAP_UPDATE_PACKAGING"
)

// TestTheKeptPageIsCurrent holds the copy in packaging/man to the page the
// program prints.
func TestTheKeptPageIsCurrent(t *testing.T) {
	fresh := Page()
	if os.Getenv(updateEnv) != "" {
		if err := os.WriteFile(keptPage, []byte(fresh), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	kept, err := os.ReadFile(keptPage)
	if err != nil {
		t.Fatal(err)
	}
	if string(kept) != fresh {
		t.Errorf("%s is not the page the option table gives; rewrite it with %s=1 go test ./internal/manual", keptPage, updateEnv)
	}
}

// TestThePageNamesEveryOption fails when an option of the table, by any of
// its spellings, is missing from the kept page.
func TestThePageNamesEveryOption(t *testing.T) {
	kept, err := os.ReadFile(keptPage)
	if err != nil {
		t.Fatal(err)
	}
	options := cli.OptionList()
	if len(options) == 0 {
		t.Fatal("the option table is empty, so nothing was checked")
	}
	for _, option := range options {
		heading := `.B "` + escape(strings.Join(option.Spellings(), ", ")) + `"`
		if !strings.Contains(string(kept), heading+"\n") {
			t.Errorf("the manual page has no entry headed %s", heading)
		}
	}
}

// TestEveryExampleIsACommandThatScansThisMachine parses each example of
// the EXAMPLES section and checks that it names no host but this one.
func TestEveryExampleIsACommandThatScansThisMachine(t *testing.T) {
	for _, example := range Examples {
		words := strings.Fields(example.Command)
		if words[0] != cli.ProgramName {
			t.Errorf("%q does not begin with the program's name", example.Command)
			continue
		}
		opts, err := cli.Parse(words[1:])
		if err != nil {
			t.Errorf("%q is refused: %v", example.Command, err)
			continue
		}
		for _, target := range opts.Targets {
			if !isLoopback(target) {
				t.Errorf("%q names %s; the examples scan this machine only", example.Command, target)
			}
		}
	}
}

// isLoopback reports whether a target written as an address or a CIDR
// block is on the loopback network.
func isLoopback(target string) bool {
	if prefix, err := netip.ParsePrefix(target); err == nil {
		return prefix.Addr().IsLoopback()
	}
	addr, err := netip.ParseAddr(target)
	return err == nil && addr.IsLoopback()
}

// knownMacros are the requests the page is written with.
var knownMacros = []string{`.\"`, ".TH", ".SH", ".SS", ".TP", ".B", ".PP", ".br"}

// TestThePageIsPlainAndWellFormed checks that the page is plain ASCII,
// that every request line is one of the macros the page is written with,
// and that no text line can be read as a request.
func TestThePageIsPlainAndWellFormed(t *testing.T) {
	for n, line := range strings.Split(strings.TrimSuffix(Page(), "\n"), "\n") {
		for _, r := range line {
			if r > unicode.MaxASCII || unicode.IsControl(r) {
				t.Errorf("line %d holds %q; the page is plain ASCII", n+1, r)
			}
		}
		if line == "" {
			t.Errorf("line %d is empty, which roff reads as a break", n+1)
		}
		if !strings.HasPrefix(line, ".") && !strings.HasPrefix(line, "'") {
			continue
		}
		macro, _, _ := strings.Cut(line, " ")
		known := false
		for _, name := range knownMacros {
			known = known || macro == name
		}
		if !known {
			t.Errorf("line %d would be read as the request %q: %s", n+1, macro, line)
		}
	}
}

// TestEscape holds the three rules of escape.
func TestEscape(t *testing.T) {
	for text, want := range map[string]string{
		"-p PORTS":    `\-p PORTS`,
		`a\b`:         `a\eb`,
		".hidden":     `\&.hidden`,
		"'quoted'":    `\&'quoted'`,
		"plain words": "plain words",
	} {
		if got := escape(text); got != want {
			t.Errorf("escape(%q) = %q, want %q", text, got, want)
		}
	}
}
