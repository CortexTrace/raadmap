package cli

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
)

// maxVulnLimit is the largest limit --vuln-limit takes. No product has
// that many published vulnerabilities, so beyond it 0 says what is meant.
const maxVulnLimit = 100000

// File name endings -oA gives each format.
const (
	extText  = ".txt"
	extXML   = ".xml"
	extGrep  = ".grep"
	extJSONL = ".jsonl"
	extHTML  = ".html"
)

// allFormats pairs each format with the ending -oA gives its file.
var allFormats = []struct {
	format, ext string
}{
	{output.FormatText, extText},
	{output.FormatXML, extXML},
	{output.FormatGrep, extGrep},
	{output.FormatJSONLines, extJSONL},
	{output.FormatHTML, extHTML},
}

// outputTo returns an apply function that asks for one results file.
func outputTo(format string) func(*Options, string) error {
	return func(o *Options, v string) error {
		o.Outputs = append(o.Outputs, Output{Format: format, Path: v})
		return nil
	}
}

// outputSpecs are the options that say what is written and where.
func outputSpecs() []*spec {
	return []*spec{
		{
			long: []string{"output-text"}, short: []string{"oN"}, kind: value, arg: "FILE", topic: topicOutput,
			help:  "Write the readable report to FILE (\"-\" for standard output).",
			apply: outputTo(output.FormatText),
		},
		{
			long: []string{"output-xml"}, short: []string{"oX"}, kind: value, arg: "FILE", topic: topicOutput,
			help:  "Write the XML report to FILE (\"-\" for standard output).",
			apply: outputTo(output.FormatXML),
		},
		{
			long: []string{"output-grep"}, short: []string{"oG"}, kind: value, arg: "FILE", topic: topicOutput,
			help:  "Write the line form to FILE (\"-\" for standard output): for each host a status line, then one line with its ports.",
			apply: outputTo(output.FormatGrep),
		},
		{
			long: []string{"output-jsonl"}, short: []string{"oJ", "o"}, kind: value, arg: "FILE", topic: topicOutput,
			help:  "Write JSON lines to FILE (\"-\" for standard output): one object for each reported port, then one for each host.",
			apply: outputTo(output.FormatJSONLines),
		},
		{
			long: []string{"output-html"}, short: []string{"oH"}, kind: value, arg: "FILE", topic: topicOutput,
			help:  "Write the HTML report to FILE (\"-\" for standard output): one page for a browser, with nothing to fetch, that shows every host, port, service and vulnerability.",
			apply: outputTo(output.FormatHTML),
		},
		{
			long: []string{"output-all"}, short: []string{"oA"}, kind: value, arg: "BASE", topic: topicOutput,
			help: "Write every format at once: BASE.txt, BASE.xml, BASE.grep, BASE.jsonl and BASE.html.",
			apply: func(o *Options, v string) error {
				if v == bareDash {
					return errors.New("needs a file name to build on; standard output can carry only one format")
				}
				for _, f := range allFormats {
					o.Outputs = append(o.Outputs, Output{Format: f.format, Path: v + f.ext})
				}
				return nil
			},
		},
		{
			long: []string{"append-output"}, topic: topicOutput,
			help:  "Add to the results files named instead of replacing them. The readable report, the line form and the JSON lines of this run are written after what a file already holds. An XML file holds one document, and a second document after the first would leave a file no reader accepts, so an XML file that already holds something is refused before the scan starts: give that output a new name.",
			apply: on(func(o *Options) *bool { return &o.AppendOutput }),
		},
		{
			long: []string{"resume"}, kind: value, arg: "FILE", topic: topicOutput,
			help: "Continue a scan that was stopped, from the JSON lines (-oJ) it wrote. Every address the earlier scan was done with is taken from FILE as it stands and is not scanned again; every other address is scanned. Given without targets, the option repeats the command line recorded in FILE, which it prints on standard error before the scan starts, so the results go where they went before, the complete results in place of the partial ones; options given beside it are added to that command line. Every output that recorded command line names must sit beside FILE, in its folder, and its JSON lines must be FILE itself; a file that names any other place is refused, and the targets and options are then given after --resume. Given with targets, the run brings its own command line, which must describe the same scan: FILE is refused when it was written for other targets, other ports or other options that shape a result.",
			apply: func(o *Options, v string) error {
				if o.Resume != "" {
					return errors.New("was given twice; a run continues one scan")
				}
				if v == bareDash {
					return errors.New("needs a file; the JSON lines of the earlier scan are not read from standard input")
				}
				o.Resume = v
				return nil
			},
		},
		{
			long: []string{"stylesheet"}, kind: value, arg: "ADDRESS", topic: topicOutput,
			help:  "Name an XSL stylesheet in the XML report: a path or a URL from which a reader, a browser for one, loads the rules that show the report as a page. RaadMap's own stylesheet is docs/raadmap.xsl in its repository. The report itself is the same with or without one.",
			apply: func(o *Options, v string) error { o.Stylesheet.set(v); return nil },
		},
		{
			long: []string{"webxml"}, topic: topicOutput,
			help:  "The same as -stylesheet with the address of RaadMap's own stylesheet on the web, in the project's repository (docs/REFERENCE.md gives the address in full).",
			apply: choose(func(o *Options) { o.WebStylesheet = true }),
		},
		{
			long: []string{"no-stylesheet"}, topic: topicOutput,
			help:  "Name no stylesheet in the XML report. This is the default; the option states it.",
			def:   "on",
			apply: choose(func(o *Options) { o.NoStylesheet = true }),
		},
		{
			long: []string{"open"}, topic: topicOutput,
			help:  "Report open ports only. This is the default for TCP ports, and the option states it. In a UDP scan it also leaves out the few silent ports that are otherwise listed for a host that reports its closed ones.",
			apply: on(func(o *Options) *bool { return &o.OpenOnly }),
		},
		{
			long: []string{"show-closed"}, topic: topicOutput,
			help:  "Report each closed port as well, with the reason.",
			apply: on(func(o *Options) *bool { return &o.ShowClosed }),
		},
		{
			long: []string{"show-filtered"}, topic: topicOutput,
			help:  "Report each filtered port as well, with the reason.",
			apply: on(func(o *Options) *bool { return &o.ShowFiltered }),
		},
		{
			long: []string{"show-all"}, topic: topicOutput,
			help: "Report every port in every state: -show-closed and -show-filtered together.",
			apply: func(o *Options, v string) error {
				b, err := parseSwitch(v)
				if err != nil {
					return err
				}
				o.ShowClosed, o.ShowFiltered = b, b
				return nil
			},
		},
		{
			long: []string{"no-vuln"}, topic: topicOutput,
			help:  "Leave product identifiers and vulnerabilities out of the results. By default each product reported is given its identifiers (CPE 2.3) and, when a local index has been built with raadmap vuln update, its version is checked against the published vulnerabilities in it. That reads files on this machine only and sends nothing. Results are then written when the scan ends; with this option JSON lines are written port by port while it runs.",
			apply: on(func(o *Options) *bool { return &o.NoVuln }),
		},
		{
			long: []string{"vuln-limit"}, kind: value, arg: "N", topic: topicOutput,
			help:  "List at most N vulnerabilities for one port, in the readable report, the JSON lines, the XML and the HTML report. Every match known to be exploited is listed whatever the limit; the rest of the room goes to the highest scores. Each port still says how many matched in all, and a closing note says how many the limit left out. 0 lists every match.",
			def:   strconv.Itoa(output.DefaultVulnerabilityLimit),
			apply: number(func(o *Options) *setting[int] { return &o.VulnLimit }, 0, maxVulnLimit),
		},
		{
			long: []string{"reason"}, topic: topicOutput,
			help:  "Add a REASON column to the readable report, saying why each port is in its state, and say what shows that each host is up. The other formats carry the reason whether or not this is given.",
			apply: on(func(o *Options) *bool { return &o.Reason }),
		},
		{
			long: colour.OptionNames, kind: value, arg: "WHEN", topic: topicOutput,
			help:   "Say when the screen is coloured: auto, always or never. With \"auto\", the readable report on standard output and the lines on standard error are each coloured when that stream is a terminal, and plain when it is a pipe or a file, when the NO_COLOR variable is set or when TERM is \"dumb\". \"always\" colours both whatever they are written to, and \"never\" colours neither. A report written to a file named with an output option is never coloured. Also spelt --colour.",
			def:    colour.Auto.String(),
			values: colour.ModeWords,
			apply: func(o *Options, v string) error {
				mode, ok := colour.ParseMode(v)
				if !ok {
					return errors.New("must be " + colourChoices)
				}
				o.Colour = mode
				return nil
			},
		},
		{
			long: []string{"packet-trace"}, topic: topicOutput,
			help:  "Print a line on standard error for every packet of the scan. A half-open scan (-sS) shows each segment it sends (SENT) and each answer it reads (RCVD), with addresses, ports, flags and sequence numbers. A scan by connection or by datagram (-sU) sends no packet of its own making, so it shows one line for each connection attempt (CONN) or datagram exchange (DGRM) and how it ended.",
			apply: on(func(o *Options) *bool { return &o.PacketTrace }),
		},
		{
			long: []string{"verbose"}, short: []string{"v"}, kind: count, topic: topicOutput,
			help:  "Say more. On standard error -v reports hosts and open ports as they are found, -vv adds changes of pace and each host's totals, -vvv every connection attempt. From -v the readable report is also written in full detail: no list is cut short, and each port carries the reason for its state, the database entry that matched and the answer the identification came from.",
			apply: verbosity(1),
		},
		{
			long: []string{"debug"}, short: []string{"d"}, kind: count, topic: topicOutput,
			help:  "The same as -vvv.",
			apply: verbosity(maxVerbosity),
		},
		{
			long: []string{"quiet"}, short: []string{"q"}, topic: topicOutput,
			help:  "Print nothing on standard error but errors: no notes, no progress and no closing remarks. When results go to files, the readable report is not shown on standard output either.",
			apply: on(func(o *Options) *bool { return &o.Quiet }),
		},
		{
			long: []string{"noninteractive"}, topic: topicOutput,
			help:  "Read no key from the keyboard while a scan runs. RaadMap never does: a scan is steered by its command line alone, and Ctrl-C stops it and writes what was found. The option is accepted so existing command lines keep working.",
			def:   alwaysOn,
			apply: always("runs without reading the keyboard"),
		},
		{
			long: []string{"stats-every"}, kind: value, arg: "TIME", topic: topicOutput,
			help: "Print a progress line on standard error every TIME.",
			apply: func(o *Options, v string) error {
				d, err := parseSpan(v)
				if err != nil {
					return err
				}
				if d < minStatsEvery {
					return errors.New("must be at least " + minStatsEvery.String())
				}
				o.StatsEvery = d
				return nil
			},
		},
	}
}

// colourChoices lists the values of the colour option, for a message.
var colourChoices = strings.Join(colour.ModeWords[:len(colour.ModeWords)-1], ", ") + " or " + colour.ModeWords[len(colour.ModeWords)-1]

// minStatsEvery keeps progress lines from flooding the screen.
const minStatsEvery = 100 * time.Millisecond

// verbosity returns an apply function that raises the verbosity by step,
// or sets it when a long form gives a level (--verbose=2).
func verbosity(step int) func(*Options, string) error {
	return func(o *Options, v string) error {
		if v != "" {
			n, err := parseInt(v, 0, maxVerbosity)
			if err != nil {
				return err
			}
			o.Verbosity = n
			return nil
		}
		o.Verbosity = min(maxVerbosity, o.Verbosity+step)
		return nil
	}
}

// WebStylesheet is the address of RaadMap's own stylesheet on the web,
// which -webxml names in the XML report.
const WebStylesheet = "https://raw.githubusercontent.com/CortexTrace/raadmap/main/docs/raadmap.xsl"

// otherSpecs are the options that print something and exit.
func otherSpecs() []*spec {
	return []*spec{
		{
			long: []string{"iflist"}, topic: topicOther,
			help:  "Print the network interfaces of this machine (name, state, hardware address and addresses) and its routes, and exit. Nothing is sent.",
			apply: on(func(o *Options) *bool { return &o.InterfaceList }),
		},
		{
			long: []string{"version"}, short: []string{"V"}, topic: topicOther,
			help:  "Print the version and exit.",
			apply: on(func(o *Options) *bool { return &o.Version }),
		},
		{
			long: []string{"help"}, short: []string{"h"}, topic: topicOther,
			help:  "Print this help and exit.",
			apply: on(func(o *Options) *bool { return &o.Help }),
		},
	}
}
