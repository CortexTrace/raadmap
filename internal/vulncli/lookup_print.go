package vulncli

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// This file writes the readable form of "vuln lookup".

// printLookup writes the readable form of a lookup.
func (e env) printLookup(r lookupReport, stale bool) {
	// The product and the version are the user's own words, repeated as
	// every command repeats a word that was typed.
	terminal.WriteLines(e.stdout, strings.TrimSpace(output.Echo(r.Product)+" "+output.Echo(r.Version)))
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
			terminal.WriteLines(e.stdout, output.ScopeHeading(section))
		}
		terminal.WriteLinef(e.stdout, "%s", headline(v))
		if v.Condition != "" {
			terminal.WriteLinef(e.stdout, "    %s%s.", conditionLabel, vuln.Clipped(v.Condition, maxSummaryLen))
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
	terminal.WriteLines(e.stdout, output.RuledOutHeading)
	for _, r := range list {
		terminal.WriteLinef(e.stdout, "%s", headline(r.Figures()))
		terminal.WriteLinef(e.stdout, "    %s%s.", conditionLabel, vuln.Clipped(r.ConditionLine(), maxSummaryLen))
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

// headline prints one vulnerability's identifier and figures on a line.
func headline(v output.Vulnerability) string {
	parts := []string{vuln.Clipped(v.ID, maxEchoLen)}
	if v.Severity != "" || v.Score > 0 {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("%s %.1f", vuln.Clipped(v.Severity, maxEchoLen), v.Score)))
	}
	if v.KnownExploited {
		parts = append(parts, "known exploited")
	}
	switch {
	case v.Likelihood >= smallestShown:
		parts = append(parts, fmt.Sprintf("likelihood %.1f%%", v.Likelihood*percent))
	case v.Likelihood > 0:
		parts = append(parts, fmt.Sprintf("likelihood under %.1f%%", smallestShown*percent))
	}
	if v.Published != "" {
		parts = append(parts, "published "+vuln.Clipped(v.Published, maxEchoLen))
	}
	switch output.ScopeKind(v.Scope) {
	case output.ScopeKindModule:
		parts = append(parts, output.ScopeModuleWord+vuln.Clipped(strings.Join(output.ScopeModules(v.Scope), ", "), maxDetailLen))
	case output.ScopeKindClient:
		parts = append(parts, output.ScopeClientWord)
	case output.ScopeKindOther:
		parts = append(parts, output.ScopeOtherWord+vuln.Clipped(v.Scope, maxEchoLen))
	}
	return strings.Join(parts, "  ")
}
