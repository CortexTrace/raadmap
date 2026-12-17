package output

import "fmt"

// This file holds what every format says of a host assessed as a likely
// honeypot (Host.Honeypot): one summary line in RaadMap's words, then the
// reasons.

// honeypotLabel opens the assessment in the text and HTML reports.
const honeypotLabel = "Likely honeypot"

// honeypotCaveat says what the assessment is and is not.
const honeypotCaveat = "an assessment from the signs listed, not a finding of fact"

// honeypotSummary says how confident the assessment is, its score and the
// honeypot programs whose defaults the host showed. Every value is
// sanitised here, once, as a value read back from a file may hold anything.
func honeypotSummary(h Honeypot) string {
	text := fmt.Sprintf("%s confidence (score %.2f)", bounded(h.Confidence, textShortLimit), h.Score)
	if len(h.Programs) > 0 {
		names, omitted := boundedList(h.Programs, textListLimit, textShortLimit)
		text += "; defaults of " + listText(names, omitted)
	}
	return text + "; " + honeypotCaveat
}

// honeypot writes the assessment that the address is likely a honeypot,
// after its operating system: the summary, then each reason on a line of
// its own. A reason can quote what a service stated, so it is written as
// service text.
func (t *textReport) honeypot(h hostReport) {
	hp := h.Honeypot
	if hp == nil {
		return
	}
	t.blank()
	t.labelled(0, honeypotLabel+": ", honeypotSummary(*hp))
	reasons, omitted := boundedList(hp.Reasons, t.opts.listLimit(), textFieldLimit)
	for _, r := range reasons {
		t.hanging(portIndent, "- ", r)
	}
	if omitted > 0 {
		t.paragraph(portIndent, fmt.Sprintf("(%d more %s)", omitted, plural(omitted, "reason", "reasons")))
	}
}

// grepHoneypotField is the line-form field of the assessment:
// "Honeypot: likely (high, 0.86)".
func grepHoneypotField(h *Honeypot) []string {
	if h == nil {
		return nil
	}
	return []string{fmt.Sprintf("Honeypot: likely (%s, %.2f)", grepValue(h.Confidence), h.Score)}
}

// xmlHoneypot is a Honeypot, under raad:hostdetail.
type xmlHoneypot struct {
	// Confidence and Score are the Honeypot fields of those names.
	Confidence safeText `xml:"confidence,attr"`
	Score      float64  `xml:"score,attr"`
	// Programs and Reasons are the Honeypot lists.
	Programs []xmlNamed `xml:"raad:program"`
	Reasons  []xmlNamed `xml:"raad:reason"`
}

// xmlHoneypotOf converts the assessment, or returns nil when there is none.
func xmlHoneypotOf(h *Honeypot) *xmlHoneypot {
	if h == nil {
		return nil
	}
	return &xmlHoneypot{Confidence: safeText(h.Confidence), Score: h.Score, Programs: named(h.Programs), Reasons: named(h.Reasons)}
}

// htmlHoneypotFields are the lines of the assessment in a host's section.
func htmlHoneypotFields(h *Honeypot) []htmlField {
	if h == nil {
		return nil
	}
	return []htmlField{
		{Label: honeypotLabel, Values: []string{honeypotSummary(*h)}},
		{Label: "Reasons", Values: cleanAll(h.Reasons)},
	}
}
