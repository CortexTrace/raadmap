// Package manual writes RaadMap's manual page, raadmap(1), from the option
// table the parser reads (cli.OptionList). The page is generated, never
// written by hand, so it cannot describe an option the program does not
// have; a copy is kept in packaging/man and a test fails when that copy is
// out of date.
//
// The page is written in the "man" macros every system that has a manual
// understands. It carries no version and no date, so the same source tree
// always gives the same page.
package manual

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// The manual's own words, kept together so they can be read and changed in
// one place.
const (
	// section is the part of the manual that holds user commands.
	section = "1"
	// summary completes the line "raadmap, raad - ...".
	summary = "find open TCP ports and identify the service behind each one"
	// homepage is where the full documentation is.
	homepage = "https://github.com/CortexTrace/raadmap"
	// permission is the sentence every page of the documentation carries.
	permission = "Scan only systems you own or are authorised in writing to test."
)

// description is the DESCRIPTION section, one paragraph to an entry.
var description = []string{
	"RaadMap connects to the ports of the hosts it is given, reports which are open, and names the service, " +
		"the product and the version behind each open port from what the service itself answers. " +
		"Every request it sends is one an ordinary client sends.",
	"With --local-network it lists every device on the networks this machine is attached to, with its hardware " +
		"address, its maker and the names it gives itself, and scans no port.",
	"After a scan each product is given its identifiers and, when a local index has been built with " +
		"\"raadmap vuln update\", its version is compared with the published vulnerabilities in that index. " +
		"The comparison is made on this machine and sends nothing.",
	"A target is a host name, an address, a range (127.0.0.1-4) or a CIDR block (127.0.0.0/30). A long option " +
		"may be written with one dash or two and takes its value after a space or an equals sign. A time is " +
		"written like 500ms, 2s or 5m, and a bare number is seconds.",
	"The readable report is written to standard output, every other format to the file named with its output " +
		"option, and notes, progress and closing remarks to standard error.",
	"The program is installed under two names, " + cli.ProgramName + " and the shorter " + cli.ShortName +
		". They are one program and take the same command line.",
}

// synopsis lists the forms of the command line, without the program name.
var synopsis = []string{
	"[options] target [target ...]",
	"--local-network [options] [target ...]",
	"vuln <update|status|lookup> [flags]",
	"vendor <update|status|lookup> [flags]",
}

// item is a term of a list with its explanation.
type item struct {
	term, text string
}

// commands are the first words that are commands of their own.
var commands = []item{
	{"vuln update", "Download the public vulnerability data and build the local index. It says nothing about any target."},
	{"vuln status", "Show when the local index was built, from what, and what it covers."},
	{"vuln lookup PRODUCT VERSION", "List the published vulnerabilities the index holds for one product and version."},
	{"vendor update", "Download the public registry that names the maker of a hardware address."},
	{"vendor status", "Show when the local copy of the registry was downloaded and what it holds."},
	{"vendor lookup ADDRESS ...", "Name the maker of one or more hardware addresses."},
	{"completion SHELL", "Print the completion script for bash, zsh, fish or powershell."},
	{"man", "Print this page in the format the man program reads."},
}

// exitStatuses are the numbers the program ends with.
var exitStatuses = []item{
	{"0", "The run finished."},
	{"1", "The run could not start, could not finish or could not write its results."},
	{"2", "The command line was wrong, or asked for something RaadMap refuses."},
}

// environment are the variables the program reads.
var environment = []item{
	{vuln.DirEnv, "The directory of the local vulnerability index, in place of the one in the user's cache directory."},
	{maker.DirEnv, "The directory of the local copy of the hardware address registry, in place of the one in the user's cache directory."},
	{vuln.APIKeyEnv, "An API key of the National Vulnerability Database, which lets \"raadmap vuln update\" download faster. It is optional."},
	{colour.NoColorEnv, "Set to anything but the empty string, it keeps colour off the screen, as no-color.org describes. \"--color always\" overrides it."},
	{colour.TermEnv, "Set to \"" + colour.DumbTerminal + "\", it keeps colour off the screen: such a terminal shows no colour. \"--color always\" overrides it."},
}

// Examples are the command lines of the EXAMPLES section, each with what it
// does. A test parses every one, so none can show an option the program
// does not have.
var Examples = []struct {
	// Command is the command line, program name included.
	Command string
	// Does says what the command does.
	Does string
}{
	{"raadmap 127.0.0.1", "Scan the 1000 most common ports of this machine and identify every service."},
	{"raadmap -p 22,80,443 -oA scan 127.0.0.1 ::1", "Scan three ports over IPv4 and IPv6 and write every format to files named scan."},
	{"raadmap -p- -T4 127.0.0.1", "Scan every port at up to a thousand connections a second."},
	{"raadmap -sn 127.0.0.0/30", "Say which of four addresses are up, and scan no port."},
	{"raadmap --local-network", "List every device on the networks this machine is attached to."},
	{"raadmap -sL 127.0.0.0/30", "Print the addresses a scan would cover, and send nothing."},
}

// page builds a manual page line by line.
type page struct {
	b strings.Builder
}

// macro writes a request line: a macro and its arguments, each quoted.
func (p *page) macro(name string, args ...string) {
	p.b.WriteString("." + name)
	for _, arg := range args {
		p.b.WriteString(` "` + strings.ReplaceAll(escape(arg), `"`, `\(dq`) + `"`)
	}
	p.b.WriteString("\n")
}

// lineWidth is the widest line of running text in the page's source. The
// man program fills paragraphs itself, so this only keeps the source
// readable.
const lineWidth = 76

// text writes running text, broken at spaces into lines of at most
// lineWidth characters. Each line is escaped on its own, because whether a
// line begins with a character roff reads as a request depends on where
// the break fell.
func (p *page) text(words string) {
	line := ""
	flush := func() {
		if line != "" {
			p.b.WriteString(escape(line) + "\n")
		}
	}
	for _, word := range strings.Fields(words) {
		if line != "" && len(line)+1+len(word) > lineWidth {
			flush()
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	flush()
}

// paragraphs writes each entry as a paragraph of its own.
func (p *page) paragraphs(entries []string) {
	for i, entry := range entries {
		if i > 0 {
			p.macro("PP")
		}
		p.text(entry)
	}
}

// list writes a list of terms, each in bold with its explanation under it.
func (p *page) list(items []item) {
	for _, it := range items {
		p.macro("TP")
		p.macro("B", it.term)
		p.text(it.text)
	}
}

// escape makes text safe as roff input. A backslash is written as the
// escape for one; a hyphen as the escape for a minus sign, so that an
// option copied from the page is typed with the character a shell expects;
// and a line that would begin with a full stop or an apostrophe, which roff
// reads as a request, is given a zero-width character first.
func escape(text string) string {
	text = strings.ReplaceAll(text, `\`, `\e`)
	text = strings.ReplaceAll(text, "-", `\-`)
	if strings.HasPrefix(text, ".") || strings.HasPrefix(text, "'") {
		text = `\&` + text
	}
	return text
}

// Page returns the manual page as roff source.
func Page() string {
	p := &page{}
	p.b.WriteString(`.\" Generated from RaadMap's option table by "raadmap man". Do not edit by hand.` + "\n")
	p.macro("TH", strings.ToUpper(cli.ProgramName), section, "", "RaadMap", "User Commands")

	p.macro("SH", "NAME")
	p.text(cli.ProgramName + ", " + cli.ShortName + " - " + summary)

	p.macro("SH", "SYNOPSIS")
	for i, form := range synopsis {
		if i > 0 {
			p.macro("br")
		}
		p.macro("B", cli.ProgramName)
		p.text(form)
	}

	p.macro("SH", "DESCRIPTION")
	p.paragraphs(append([]string{permission}, description...))

	p.macro("SH", "OPTIONS")
	options := cli.OptionList()
	for _, topic := range cli.TopicNames() {
		p.macro("SS", topic)
		for _, option := range options {
			if option.Topic == topic {
				p.option(option)
			}
		}
	}

	p.macro("SH", "TIMING TEMPLATES")
	p.text("A timing template sets the rate, the time limits and the retries together. It is chosen by its number or by either of its names.")
	for _, t := range cli.Templates() {
		p.macro("TP")
		p.macro("B", fmt.Sprintf("-T%d, %s, %s", t.Number, t.Name, t.Alias))
		p.text(fmt.Sprintf("New connections a second, at most: %d. Time for a port to answer: %s. Retries: %d.",
			t.Rate, t.ConnectTimeout, t.MaxRetries))
		p.macro("br")
		p.text("In short: " + t.Summary + ".")
	}

	p.macro("SH", "COMMANDS")
	p.text("When the first word of the command line is one of these, the rest is read by that command and no scan is run.")
	p.list(commands)

	p.macro("SH", "NOT OFFERED")
	p.text("An option is accepted only when RaadMap does what it asks for. Every other spelling is refused with a message that says why, " +
		"and none is silently ignored. Options whose purpose is to hide a scan from the people defending a network are out of scope. " +
		"\"raadmap -h\" lists what is refused.")

	p.macro("SH", "EXIT STATUS")
	p.list(exitStatuses)

	p.macro("SH", "ENVIRONMENT")
	p.list(environment)

	p.macro("SH", "EXAMPLES")
	p.text("Every example scans the machine it is run on.")
	for _, example := range Examples {
		p.macro("TP")
		p.macro("B", example.Command)
		p.text(example.Does)
	}

	p.macro("SH", "SEE ALSO")
	p.text("The full reference, the output formats and the other pages of the documentation are at " + homepage + ".")

	p.macro("SH", "AUTHORS")
	p.text("RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the CortexTrace team.")

	p.macro("SH", "COPYRIGHT")
	p.text("Copyright 2026 CortexTrace. Released under the Apache License 2.0.")
	return p.b.String()
}

// option writes one option: its spellings in bold, what it does, its
// default when it states one, and an example.
func (p *page) option(option cli.OptionInfo) {
	p.macro("TP")
	p.macro("B", strings.Join(option.Spellings(), ", "))
	p.text(option.Help)
	if option.Default != "" {
		p.macro("br")
		p.text("Default: " + option.Default + ".")
	}
	p.macro("br")
	p.text("Example: " + option.Example)
}
