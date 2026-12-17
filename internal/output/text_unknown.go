package output

import (
	"fmt"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes the block for a service nothing specific in the database
// matched: what it answered to each probe, and how to describe it to the
// database so the next scan names it.

// Words and limits of the block.
const (
	// describeHowTo tells the reader how to add the service to the database.
	describeHowTo = "To describe it to RaadMap's database (docs/DATABASE.md), add an entry to db/<family>.yaml " +
		"naming the probe, a pattern that matches its answer, the product and where the knowledge came from; " +
		"or record a copy you run yourself with the collector, tools/observe."
	// quotingNote explains the escapes in a quoted answer.
	quotingNote = `Answers are quoted as received and are untrusted; \r, \n, \t and \xNN stand for bytes, and \\ for a backslash.`
	// noFingerprintText says that a service is unidentified.
	noFingerprintText = "No specific fingerprint in RaadMap's database matched this service."
	// registeredForLabel opens the line naming the service registered for
	// the port. It is a label, so the hanging indent that keeps the name
	// (which a hostile input may set) from starting a line also reads as
	// the layout of every other "Label: value" line.
	registeredForLabel = "Registered for: "
	// guessFromNumberText follows the quoted name and takes the port number.
	guessFromNumberText = ", a guess from port %d, not an identification."
	// nothingQuotedText is said of a service that answered no probe.
	nothingQuotedText = "It sent nothing RaadMap could quote in answer to its probes."
	// textAnswerLimit is the most characters printed of one quoted answer:
	// what EvidenceMaxBytes bytes come to when every one needs an escape, so
	// an answer the scanner quoted is never cut here.
	textAnswerLimit = EvidenceMaxBytes * hexEscapeLength
)

// answerGroup is one distinct answer and every probe that drew it.
type answerGroup struct {
	// Probes names the probes, in the order their answers were received.
	Probes []string
	// Answer is the answer each of them drew.
	Answer Evidence
}

// groupAnswers folds answers that are the same (the same quoted bytes, on the
// same side of TLS, cut or whole alike) into one group each, in the order
// first received. A service that says one thing to every probe it does not
// understand is then quoted once, under the names of all those probes.
func groupAnswers(answers []Evidence) []answerGroup {
	type key struct {
		data      string
		overTLS   bool
		truncated bool
	}
	var groups []answerGroup
	index := map[key]int{}
	for _, answer := range answers {
		k := key{data: answer.Data, overTLS: answer.OverTLS, truncated: answer.Truncated}
		i, seen := index[k]
		if !seen {
			i = len(groups)
			index[k] = i
			groups = append(groups, answerGroup{Answer: answer})
		}
		groups[i].Probes = append(groups[i].Probes, answer.Probe)
	}
	return groups
}

// notIdentified writes the block for a port whose service nothing specific
// matched: that it is unidentified, what the port number suggests, each
// distinct answer with the probes that drew it, and how to describe the
// service to the database.
func (t *textReport) notIdentified(rec Record) {
	if !unidentified(rec) {
		return
	}
	t.styledLine(portIndent, colour.Label, "Not identified")
	t.paragraph(sectionIndent, noFingerprintText)
	if rec.ServiceGuess != "" {
		t.hanging(sectionIndent, registeredForLabel,
			`"`+bounded(rec.ServiceGuess, textShortLimit)+`"`+fmt.Sprintf(guessFromNumberText, rec.Port))
	}
	if len(rec.Answers) == 0 {
		t.paragraph(sectionIndent, nothingQuotedText)
		return
	}
	t.paragraph(sectionIndent, quotingNote)
	groups := groupAnswers(rec.Answers)
	shown := groups
	if limit := t.opts.listLimit(); limit > 0 && len(shown) > limit {
		shown = shown[:limit]
	}
	for _, group := range shown {
		t.answer(group)
	}
	if rest := len(groups) - len(shown); rest > 0 {
		t.paragraph(answerIndent, fmt.Sprintf("and %d more; the JSON lines and XML reports quote every one.", rest))
	}
	t.paragraph(sectionIndent, describeHowTo)
}

// answer writes one quoted answer: the probes that drew it, then the answer
// itself, a line of the service's reply to a row.
func (t *textReport) answer(group answerGroup) {
	lead, probes := t.answerTitle(group)
	t.hanging(answerIndent, lead, probes)
	room := max(t.width-quoteIndent, minValueWidth)
	for _, row := range wrapQuoted(boundedQuoted(group.Answer.Data, textAnswerLimit), room) {
		t.line(quoteIndent, row)
	}
}

// answerTitle is the line above a quoted answer, in two parts: the report's
// own word that opens it, then the probes the answer came from, whether it
// was inside TLS and whether the quote is the whole answer.
func (t *textReport) answerTitle(group answerGroup) (lead, probes string) {
	names, omitted := boundedList(group.Probes, t.opts.listLimit(), textShortLimit*2)
	probes = listText(names, omitted)
	if group.Answer.OverTLS {
		probes += ", inside TLS"
	}
	if group.Answer.Truncated {
		probes += fmt.Sprintf(", first %d bytes", EvidenceMaxBytes)
	}
	return plural(len(group.Probes), "probe ", "probes "), probes + ":"
}
