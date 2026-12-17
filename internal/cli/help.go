package cli

import (
	"fmt"
	"strings"
)

// Layout of the help text.
const (
	// helpWidth is the widest line of help.
	helpWidth = 78
	// helpIndent is the indent of an option's description.
	helpIndent = "      "
	// nameIndent is the indent of an option's names.
	nameIndent = "  "
)

// helpIntro opens the help text.
const helpIntro = `RaadMap %s
Scans TCP, UDP and SCTP ports and IP protocols, and identifies the service,
product and version behind each open port. TCP ports are scanned by ordinary
connection (-sT) unless a scan of packets RaadMap builds itself is asked
for (-sS, -sA, -sW, -sM); UDP ports by datagram (-sU), SCTP ports by INIT
(-sY) and IP protocols by number (-sO).
With --local-network it finds every device on the networks this machine is
attached to, with its hardware address, its maker and the names it gives
itself, even one that filters every port.

Usage: raadmap [options] target [target ...]
       raadmap --local-network [options] [target ...]
       raadmap vuln <update|status|lookup> [flags]
       raadmap vendor <update|status|lookup> [flags]

Scan only systems you own or are authorised in writing to test.

The readable report goes to standard output; the output options write the
other formats to files. After a scan each product is given its identifiers
and, when "raadmap vuln update" has built a local index, its version is
checked against the published vulnerabilities in it, on this machine.

A target is a host name, an address (127.0.0.1, ::1), a range (127.0.0.1-4,
127.0.0.1-127.0.0.4) or a CIDR block (127.0.0.0/30). Long options may be
written with one dash or two, and take their value after a space or "=".
Times are written like 500ms, 2s or 5m; a bare number is seconds.
`

// helpExamples closes the help text.
const helpExamples = `
EXAMPLES
  raadmap 127.0.0.1
      The 1000 most common ports of this machine, services identified.
  raadmap -p- -T4 127.0.0.1
      Every port, at a thousand connections a second.
  raadmap -p 22,80,443 -sV -oA scan 127.0.0.1 ::1
      Three ports on IPv4 and IPv6 loopback, written in every format.
  raadmap -sn 127.0.0.0/30
      Which of four addresses are up; no port is scanned.
  raadmap --local-network
      Every device on the networks this machine is attached to: address,
      hardware address and how it was found. No port is scanned.
  raadmap vuln update
      Build or refresh the local vulnerability index. This command and
      the next are the only ones that download anything, and neither says
      anything about any target.
  raadmap vendor update
      Download the public registry that names the maker of a device from
      its hardware address.

The full reference is docs/REFERENCE.md; docs/OUTPUT.md describes the formats,
docs/DISCOVERY.md local network discovery, docs/VENDORS.md the makers and
docs/VULNERABILITIES.md the matching.
`

// Help returns the help text for the given version of the program.
func Help(version string) string {
	var b strings.Builder
	fmt.Fprintf(&b, helpIntro, version)
	for t := topicTargets; t <= topicOther; t++ {
		fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(topicTitles[t]))
		for _, s := range allSpecs() {
			if s.topic == t {
				writeSpec(&b, s)
			}
		}
		if t == topicTiming {
			writeTemplates(&b)
		}
	}
	writeRefusals(&b)
	b.WriteString(helpExamples)
	return b.String()
}

// writeSpec prints one option: its spellings, then its description.
func writeSpec(b *strings.Builder, s *spec) {
	fmt.Fprintf(b, "%s%s\n", nameIndent, strings.Join(spellings(s.short, s.long, s.kind, s.arg), ", "))
	text := s.help
	if s.def != "" {
		text += " Default: " + s.def + "."
	}
	for _, line := range wrap(text, helpWidth-len(helpIndent)) {
		fmt.Fprintf(b, "%s%s\n", helpIndent, line)
	}
}

// spellings lists every way to type an option, short forms first.
func spellings(short, long []string, k kind, arg string) []string {
	var out []string
	for _, name := range short {
		switch k {
		case value:
			out = append(out, "-"+name+" "+arg)
		case joined:
			out = append(out, "-"+name+"["+arg+"]")
		default:
			out = append(out, "-"+name)
		}
	}
	for _, name := range long {
		if k == value {
			out = append(out, "--"+name+" "+arg)
		} else {
			out = append(out, "--"+name)
		}
	}
	return out
}

// writeTemplates prints the timing templates as a table.
func writeTemplates(b *strings.Builder) {
	fmt.Fprintf(b, "\n%sTiming templates (docs/REFERENCE.md gives every value):\n", nameIndent)
	fmt.Fprintf(b, "%s%-4s %-8s %-11s %6s  %-8s %s\n", helpIndent, "-T", "name", "also", "rate/s", "timeout", "retries")
	for _, t := range templates {
		fmt.Fprintf(b, "%s%-4d %-8s %-11s %6d  %-8s %d\n", helpIndent, t.Number, t.Name, t.Alias, t.Rate, t.ConnectTimeout, t.MaxRetries)
	}
}

// refusalHeadings introduce each kind of refusal in the help text.
var refusalHeadings = []struct {
	class   refusalClass
	heading string
}{
	{planned, "Not implemented yet"},
	{absent, "Not available"},
	{hiding, "Out of scope, their purpose being to hide a scan from defenders"},
}

// writeRefusals prints what RaadMap refuses, by kind.
func writeRefusals(b *strings.Builder) {
	b.WriteString("\nNOT OFFERED\n")
	b.WriteString(nameIndent + "These are refused with a message; none is silently ignored.\n")
	for _, h := range refusalHeadings {
		fmt.Fprintf(b, "%s%s:\n", nameIndent, h.heading)
		for i := range refusals {
			r := &refusals[i]
			if r.class != h.class {
				continue
			}
			line := r.what + " (" + strings.Join(spellings(r.short, r.long, flag, ""), ", ") + ")"
			for n, l := range wrap(line, helpWidth-len(helpIndent)-len(nameIndent)) {
				if n > 0 {
					l = nameIndent + l
				}
				fmt.Fprintf(b, "%s%s\n", helpIndent, l)
			}
		}
	}
}

// wrap breaks text into lines of at most width characters at spaces.
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case len(line)+1+len(word) > width:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
