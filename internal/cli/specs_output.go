package cli

import (
	"errors"
	"strconv"
	"time"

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
)

// allFormats pairs each format with the ending -oA gives its file.
var allFormats = []struct {
	format, ext string
}{
	{output.FormatText, extText},
	{output.FormatXML, extXML},
	{output.FormatGrep, extGrep},
	{output.FormatJSONLines, extJSONL},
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
			long: []string{"output-all"}, short: []string{"oA"}, kind: value, arg: "BASE", topic: topicOutput,
			help: "Write every format at once: BASE.txt, BASE.xml, BASE.grep and BASE.jsonl.",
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
			long: []string{"open"}, topic: topicOutput,
			help:  "Report open ports only. This is the default; the option states it.",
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
			help:  "List at most N vulnerabilities for one port, in the readable report, the JSON lines and the XML. Every match known to be exploited is listed whatever the limit; the rest of the room goes to the highest scores. Each port still says how many matched in all, and a closing note says how many the limit left out. 0 lists every match.",
			def:   strconv.Itoa(output.DefaultVulnerabilityLimit),
			apply: number(func(o *Options) *setting[int] { return &o.VulnLimit }, 0, maxVulnLimit),
		},
		{
			long: []string{"reason"}, topic: topicOutput,
			help:  "Add a REASON column to the readable report, saying why each port is in its state, and say what shows that each host is up. The other formats carry the reason whether or not this is given.",
			apply: on(func(o *Options) *bool { return &o.Reason }),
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

// otherSpecs are the options that print something and exit.
func otherSpecs() []*spec {
	return []*spec{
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
