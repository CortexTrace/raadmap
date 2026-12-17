package cli

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/vuln"
)

// The pages whose command lines and option names are checked against the
// option table.
var checkedPages = []string{"../../README.md", "../../docs/REFERENCE.md", "../../docs/PERFORMANCE.md", "../../docs/DISCOVERY.md", "../../docs/VENDORS.md"}

// Patterns that find command lines and option names in a page.
var (
	// inlineCommand matches a command line written as inline code.
	inlineCommand = regexp.MustCompile("`((?:\\./)?raadmap [^`]+)`")
	// longOption matches a long option name with its two dashes.
	longOption = regexp.MustCompile(`--([a-z][a-z0-9-]*)`)
)

// The first words that hand a command line to commands of their own, which
// have their own flags and are not read by this package.
const (
	// vulnCommand runs the vulnerability commands.
	vulnCommand = "vuln"
	// vendorCommand runs the commands that keep the registry of hardware
	// address blocks.
	vendorCommand = "vendor"
)

// subCommands lists, for each such first word, the commands a page may
// show after it.
var subCommands = map[string][]string{
	vulnCommand:   {"update", "status", "lookup", "help"},
	vendorCommand: {"update", "status", "lookup", "help"},
}

// pageCommands returns every raadmap command line a page shows: lines of
// code blocks that start with the program's name, and inline code that
// does. The synopsis, which is not a command line, is left out. Scan
// command lines are returned without the program's name; the command lines
// of the vulnerability and vendor commands are returned apart, by their
// first word and without it.
func pageCommands(text string) (scans []string, subs map[string][]string) {
	subs = map[string][]string{}
	keep := func(line string) {
		line = strings.TrimPrefix(strings.TrimSpace(line), "./")
		line = strings.TrimPrefix(line, vuln.APIKeyEnv+"=your-key ")
		if !strings.HasPrefix(line, programName+" ") || strings.Contains(line, "[") {
			return
		}
		line, _, _ = strings.Cut(line, " | ")
		line, _, _ = strings.Cut(line, " > ")
		command := strings.TrimSpace(strings.TrimPrefix(line, programName))
		for word := range subCommands {
			if rest, is := strings.CutPrefix(command, word+" "); is {
				subs[word] = append(subs[word], rest)
				return
			}
		}
		scans = append(scans, command)
	}
	inBlock := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inBlock = !inBlock
			continue
		}
		if inBlock {
			keep(line)
			continue
		}
		for _, m := range inlineCommand.FindAllStringSubmatch(line, -1) {
			keep(m[1])
		}
	}
	return scans, subs
}

func TestEveryCommandLineInTheDocumentationIsValid(t *testing.T) {
	for _, path := range checkedPages {
		page, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		commands, subs := pageCommands(string(page))
		if len(commands) == 0 {
			t.Errorf("%s shows no command line; the check is not looking at it properly", path)
		}
		for word, shown := range subs {
			for _, command := range shown {
				if name := strings.Fields(command)[0]; !slices.Contains(subCommands[word], name) {
					t.Errorf("%s shows %q, and %q is not a command of %q", path, programName+" "+word+" "+command, name, programName+" "+word)
				}
			}
		}
		for _, command := range commands {
			opts, err := Parse(strings.Fields(command))
			if err != nil {
				t.Errorf("%s shows %q, which is refused: %v", path, programName+" "+command, err)
				continue
			}
			if plansNoScan(opts) {
				continue
			}
			plan, err := Build(context.Background(), opts, exampleEnv())
			if err != nil {
				t.Errorf("%s shows %q, which cannot be planned: %v", path, programName+" "+command, err)
				continue
			}
			if !plan.Local.TargetsNamed {
				// A local network discovery that names no target looks at
				// the reader's own networks, whichever they are: it names
				// nobody else's host.
				continue
			}
			for _, target := range plan.Targets {
				if !target.Addr.IsLoopback() {
					t.Errorf("%s shows %q, which scans %s; the documentation scans this machine only", path, programName+" "+command, target.Addr)
				}
			}
		}
	}
}

func TestPageCommandsTellScansFromTheCommandsOfTheirOwn(t *testing.T) {
	page := "```sh\nraadmap -p 22 127.0.0.1 | jq .\nraadmap vuln update\nNVD_API_KEY=your-key raadmap vuln update\n" +
		"raadmap vendor update\nraadmap [options] target\n```\n" +
		"Run `raadmap vuln lookup OpenSSH 9.6p1`, `raadmap vendor status` or `raadmap -sn 127.0.0.1`.\n"
	scans, subs := pageCommands(page)
	if want := []string{"-p 22 127.0.0.1", "-sn 127.0.0.1"}; !slices.Equal(scans, want) {
		t.Errorf("scans = %q, want %q", scans, want)
	}
	if want := []string{"update", "update", "lookup OpenSSH 9.6p1"}; !slices.Equal(subs[vulnCommand], want) {
		t.Errorf("vulnerability commands = %q, want %q", subs[vulnCommand], want)
	}
	if want := []string{"update", "status"}; !slices.Equal(subs[vendorCommand], want) {
		t.Errorf("vendor commands = %q, want %q", subs[vendorCommand], want)
	}
}

// otherProgramsOptions are long options the pages show that belong to
// another program: the install script (--user) and the checksum tool
// (--ignore-missing), in the commands that install a release. They are
// named here one by one, so that any other word behind two dashes is
// still held to RaadMap's own table.
var otherProgramsOptions = []string{"user", "ignore-missing"}

func TestEveryLongOptionInTheDocumentationExists(t *testing.T) {
	for _, path := range checkedPages {
		page, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range longOption.FindAllStringSubmatch(string(page), -1) {
			name := m[1]
			if slices.Contains(otherProgramsOptions, name) {
				continue
			}
			if lookup.long[name] == nil && lookup.refuseLong[name] == nil {
				t.Errorf("%s names --%s, which is neither an option nor a refused spelling", path, name)
			}
		}
	}
}

// thousands writes a number with a comma between thousands, as the pages
// do.
func thousands(n int) string {
	text := fmt.Sprint(n)
	const group = 3
	for i := len(text) - group; i > 0; i -= group {
		text = text[:i] + "," + text[i:]
	}
	return text
}

func TestReadmeTimingTableMatchesTheTemplates(t *testing.T) {
	page, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, tpl := range templates {
		name := "`" + tpl.Name + "`"
		if tpl.Number == DefaultTemplate {
			name += " (the default)"
		}
		row := fmt.Sprintf("| %d | %s | %s | %s | %d |", tpl.Number, name, thousands(tpl.Rate), tpl.ConnectTimeout, tpl.MaxRetries)
		if !strings.Contains(string(page), row) {
			t.Errorf("README.md lacks the timing row %q", row)
		}
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int]string{5: "5", 100: "100", 1000: "1,000", 65535: "65,535", 1234567: "1,234,567"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}
