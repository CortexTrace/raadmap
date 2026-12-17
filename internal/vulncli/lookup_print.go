package vulncli

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// This file writes the readable form of "vuln lookup".

// printLookup writes the readable form of a lookup.
func (e env) printLookup(r lookupReport, stale bool) {
	// The product and the version are the user's own words, repeated as
	// every command repeats a word that was typed.
	terminal.WriteStyled(e.stdout, e.colours.PaletteFor(e.stdout), colour.Heading, strings.TrimSpace(output.Echo(r.Product)+" "+output.Echo(r.Version)))
	for _, name := range r.CPE {
		terminal.WriteLinef(e.stdout, "  %s", vuln.Clipped(name, maxDetailLen))
	}
	if len(r.Editions) > 0 {
		terminal.WriteLinef(e.stdout, "  edition or build: %s", vuln.Clipped(strings.Join(r.Editions, ", "), maxDetailLen))
	}
	terminal.WriteLinef(e.stdout, "  index built %s", r.IndexBuilt)
	terminal.WriteLines(e.stdout, "")
	if !r.Covered {
		terminal.WriteLines(e.stdout, "The index was not built for this product, so nothing was looked up. Run \"raadmap vuln update\" to include every product in the current table.")
		return
	}
	e.printMatches(r.Vulnerabilities)
	e.printRuledOut(r.RuledOut, len(r.Vulnerabilities) > 0)
	switch {
	case r.Total == 0:
		if len(r.RuledOut) > 0 {
			// Set the closing lines apart from the list above them.
			terminal.WriteLines(e.stdout, "")
		}
		terminal.WriteLines(e.stdout, "No published vulnerability in the index matches this version.")
	case r.Total > len(r.Vulnerabilities):
		terminal.WriteLines(e.stdout, "")
		terminal.WriteLinef(e.stdout, "%s matched. Listed: %d, those known to be exploited first. %s Use -limit 0 for all.",
			thousands(r.Total), len(r.Vulnerabilities), notListed(r))
	default:
		terminal.WriteLines(e.stdout, "")
		terminal.WriteLinef(e.stdout, "%s matched.", thousands(r.Total))
	}
	if r.Scoped > 0 {
		terminal.WriteLinef(e.stdout, "Of those matched: %d may apply to a server of this product; %d client-side or needing a module, by their own description.", r.Total-r.Scoped, r.Scoped)
	}
	if conditioned := output.CountConditioned(r.Vulnerabilities); conditioned > 0 {
		terminal.WriteLinef(e.stdout, "Listed with a condition: %d known to be exploited, each published under a condition that was not named; its line says which.", conditioned)
	}
	if r.Conditional > 0 {
		terminal.WriteLinef(e.stdout, "Left out: %d published as applying only to one edition or build of the product, only together with another product such as one operating system, or with no release named; none of them is known to be exploited. Name the edition with -edition, or the system with -os, to match those for it.", r.Conditional)
	}
	if r.RuledOutTotal > 0 {
		terminal.WriteLinef(e.stdout, "Ruled out: %d published only for an operating system of another family than the one named with -os; %s.", r.RuledOutTotal, ruledOutExploited(r.RuledOutKnownExploited))
	}
	if stale {
		terminal.WriteLines(e.stdout, "The index is more than a week old. Run \"raadmap vuln update\" to refresh it.")
	}
	terminal.WriteLines(e.stdout, "", vuln.MatchNotice)
}

// ruledOutExploited says how many of the records a lookup ruled out are
// known to be exploited, and that each of those is listed above all the
// same: such a record is never absent from the answer.
func ruledOutExploited(exploited int) string {
	if exploited == 0 {
		return "none of them is known to be exploited"
	}
	return fmt.Sprintf(`%d of them known to be exploited, listed above after "Ruled out:" and counted with no match`, exploited)
}

// notListed says how many matches a limited list leaves out, how many of
// those carry a scope, and that none of them is known to be exploited.
func notListed(r lookupReport) string {
	note := fmt.Sprintf("Not listed: %d", r.Total-len(r.Vulnerabilities))
	if scoped := r.Scoped - output.CountScoped(r.Vulnerabilities); scoped > 0 {
		note += fmt.Sprintf(", %d of them client-side or needing a module", scoped)
	}
	return note + "; none of them is known to be exploited."
}

// printMatches lists the matches in the order the lookup returned them
// (output.MoreUrgent): those known to be exploited and those that may apply
// to a server first, then each kind of scoped match under the line that
// says what the scope means (output.ScopeHeading). A match listed under a
// condition that was not named states it on a line of its own.
func (e env) printMatches(list []output.Vulnerability) {
	section := output.ScopeKindService
	for i, v := range list {
		if next := output.ListSection(v); next != section {
			section = next
			if i > 0 {
				terminal.WriteLines(e.stdout, "")
			}
			terminal.WriteStyled(e.stdout, e.colours.PaletteFor(e.stdout), colour.Label, output.ScopeHeading(section))
		}
		e.writeHeadline(v)
		if v.Condition != "" {
			e.writeCondition(v.Condition)
		}
		if v.Summary != "" {
			terminal.WriteLinef(e.stdout, "    %s", vuln.Clipped(v.Summary, maxSummaryLen))
		}
	}
}

// printRuledOut lists, after the matches, the records known to be exploited
// that the lookup ruled out: the line that says what the list is
// (output.RuledOutHeading), then each entry with its figures, its condition
// and what ruled it out, and its summary. afterMatches says the list of
// matches was printed before it, so a blank line sets the two apart.
func (e env) printRuledOut(list []output.RuledOut, afterMatches bool) {
	if len(list) == 0 {
		return
	}
	if afterMatches {
		terminal.WriteLines(e.stdout, "")
	}
	terminal.WriteStyled(e.stdout, e.colours.PaletteFor(e.stdout), colour.Label, output.RuledOutHeading)
	for _, r := range list {
		e.writeHeadline(r.Figures())
		e.writeCondition(r.ConditionLine())
		if r.Summary != "" {
			terminal.WriteLinef(e.stdout, "    %s", vuln.Clipped(r.Summary, maxSummaryLen))
		}
	}
}

// maxSummaryLen bounds a printed summary and a printed condition.
const maxSummaryLen = 300

// conditionLabel opens the line that states a condition a listed match is
// published under and the lookup was not told of
// (output.Vulnerability.Condition).
const conditionLabel = "Condition: "

// headline is the first line of a listed vulnerability, as text: its
// pieces (headlineParts) joined.
func headline(v output.Vulnerability) string {
	var words []string
	for _, part := range headlineParts(v) {
		words = append(words, part.Text)
	}
	return strings.Join(words, headlineGap)
}

// headlineGap stands between two pieces of a headline.
const headlineGap = "  "

// headlineParts are the pieces of the first line of a listed
// vulnerability: its identifier, its severity and score, whether it is
// known to be exploited, the likelihood of exploitation, when it was
// published and the scope its description gives it. The identifier and the
// severity are in the colour of the severity band, and the mark of one
// known to be exploited in its own, as in the scan's report.
func headlineParts(v output.Vulnerability) []terminal.Part {
	band := colour.Severity(v.Severity)
	parts := []terminal.Part{{Style: band, Text: vuln.Clipped(v.ID, maxEchoLen)}}
	if v.Severity != "" || v.Score > 0 {
		parts = append(parts, terminal.Part{Style: band, Text: strings.TrimSpace(fmt.Sprintf("%s %.1f", vuln.Clipped(v.Severity, maxEchoLen), v.Score))})
	}
	if v.KnownExploited {
		parts = append(parts, terminal.Part{Style: colour.Exploited, Text: "known exploited"})
	}
	var rest []string
	switch {
	case v.Likelihood >= smallestShown:
		rest = append(rest, fmt.Sprintf("likelihood %.1f%%", v.Likelihood*percent))
	case v.Likelihood > 0:
		rest = append(rest, fmt.Sprintf("likelihood under %.1f%%", smallestShown*percent))
	}
	if v.Published != "" {
		rest = append(rest, "published "+vuln.Clipped(v.Published, maxEchoLen))
	}
	switch output.ScopeKind(v.Scope) {
	case output.ScopeKindModule:
		rest = append(rest, output.ScopeModuleWord+vuln.Clipped(strings.Join(output.ScopeModules(v.Scope), ", "), maxDetailLen))
	case output.ScopeKindClient:
		rest = append(rest, output.ScopeClientWord)
	case output.ScopeKindOther:
		rest = append(rest, output.ScopeOtherWord+vuln.Clipped(v.Scope, maxEchoLen))
	}
	for _, word := range rest {
		parts = append(parts, terminal.Part{Text: word})
	}
	return parts
}

// writeHeadline prints the first line of a listed vulnerability, its
// pieces in their colours where stdout is coloured.
func (e env) writeHeadline(v output.Vulnerability) {
	parts := headlineParts(v)
	line := make([]terminal.Part, 0, 2*len(parts))
	for i, part := range parts {
		if i > 0 {
			line = append(line, terminal.Part{Text: headlineGap})
		}
		line = append(line, part)
	}
	terminal.WriteParts(e.stdout, e.colours.PaletteFor(e.stdout), line...)
}

// writeCondition prints the line that states the condition a listed match
// or a ruled-out record is published under, its label in the colour of a
// label where stdout is coloured.
func (e env) writeCondition(condition string) {
	terminal.WriteParts(e.stdout, e.colours.PaletteFor(e.stdout), terminal.Part{Text: "    "},
		terminal.Part{Style: colour.Label, Text: strings.TrimSpace(conditionLabel)},
		terminal.Part{Text: " " + vuln.Clipped(condition, maxSummaryLen) + "."})
}
