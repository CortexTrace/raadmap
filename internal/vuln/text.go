package vuln

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxSummaryRunes bounds the summary kept for one vulnerability.
const maxSummaryRunes = 240

// ellipsis marks a summary that was cut.
const ellipsis = "..."

// minSentenceRunes is the shortest text accepted as a first sentence; a
// shorter cut is usually an abbreviation such as "e.g." and is skipped.
const minSentenceRunes = 20

// vulnerabilityID is the shape of a vulnerability identifier, as the
// catalogue of known exploited vulnerabilities defines it in its schema.
var vulnerabilityID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// Clipped makes text from the index or from a server safe to print and cuts
// it to limit characters: it applies the cleaning the index itself applies
// when it is built. It is not output.Printable, which writes out what does
// not print and cuts nothing.
func Clipped(s string, limit int) string { return cleanText(s, limit) }

// cleanText makes downloaded text safe to print and store: every control
// character, including the escape that starts a terminal sequence, and
// every invalid byte becomes a space; runs of spaces collapse; and the
// result is cut to limit runes.
func cleanText(s string, limit int) string {
	var b strings.Builder
	count := 0
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
			count++
		}
		space = false
		if count >= limit {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// summarise returns the first sentence of a description, cleaned and cut
// to maxSummaryRunes. A cut summary ends with an ellipsis.
func summarise(description string) string {
	text := cleanText(description, 4*maxSummaryRunes)
	if end := firstSentenceEnd(text); end > 0 {
		text = text[:end]
	}
	runes := []rune(text)
	if len(runes) <= maxSummaryRunes {
		return text
	}
	return strings.TrimSpace(string(runes[:maxSummaryRunes-len(ellipsis)])) + ellipsis
}

// firstSentenceEnd returns the byte length of the first sentence of text,
// full stop included, or 0 when the text is one sentence. A full stop ends
// a sentence when a space and an upper-case letter or a digit follow it and
// enough text comes before it.
func firstSentenceEnd(text string) int {
	runes := 0
	for i, r := range text {
		runes++
		if r != '.' || runes < minSentenceRunes {
			continue
		}
		rest := text[i+1:]
		if len(rest) < 2 || rest[0] != ' ' {
			continue
		}
		next, _ := utf8.DecodeRuneInString(rest[1:])
		if unicode.IsUpper(next) || unicode.IsDigit(next) {
			return i + 1
		}
	}
	return 0
}

// severityBand returns a published severity band in lower case, or "" when
// it is not one of the four the output defines.
func severityBand(s string) string {
	switch band := strings.ToLower(strings.TrimSpace(s)); band {
	case "critical", "high", "medium", "low":
		return band
	}
	return ""
}

// dateOnly returns the date part of a published timestamp such as
// "2024-07-01T13:15:06.467", or "" when it does not start with a date.
func dateOnly(timestamp string) string {
	const dateLen = len("2006-01-02")
	if len(timestamp) < dateLen {
		return ""
	}
	date := timestamp[:dateLen]
	for i := 0; i < dateLen; i++ {
		c := date[i]
		if i == 4 || i == 7 {
			if c != '-' {
				return ""
			}
			continue
		}
		if c < '0' || c > '9' {
			return ""
		}
	}
	return date
}
