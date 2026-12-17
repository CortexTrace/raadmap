package httpmsg

import (
	"bytes"
	"html"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Reporting bounds for values read from a page.
const (
	// MaxTitleRunes bounds a reported page title.
	MaxTitleRunes = 120
	// MaxGeneratorRunes bounds a reported generator value.
	MaxGeneratorRunes = 120
)

// Scanning limits for an HTML body.
const (
	// maxElementBytes is how much of one element's text or one tag is read.
	maxElementBytes = 2048
	// maxMetaTags is how many meta elements are examined for a generator.
	maxMetaTags = 64
)

// Markers of the HTML constructs the scanner looks for.
const (
	commentOpen   = "<!--"
	commentClose  = "-->"
	titleOpen     = "<title"
	titleClose    = "</title"
	metaOpen      = "<meta"
	generatorName = "generator"
)

// Title returns the text of the page's first title element: character
// references decoded, white space folded and bounded to MaxTitleRunes,
// every other character kept as the page holds it (safetext.Field), for
// the output formats to escape. It returns "" when the body has no title. A title the
// answer was cut off inside is returned as far as it arrived.
func (a Answer) Title() string {
	doc := stripComments(a.Body)
	lower := asciiLower(doc)
	start := indexTag(lower, titleOpen)
	if start < 0 {
		return ""
	}
	open := bytes.IndexByte(lower[start:], '>')
	if open < 0 {
		return ""
	}
	text := doc[start+open+1:]
	if end := bytes.Index(lower[start+open+1:], []byte(titleClose)); end >= 0 {
		text = text[:end]
	}
	if len(text) > maxElementBytes {
		text = text[:maxElementBytes]
	}
	return safetext.Field(html.UnescapeString(decodeText(text)), MaxTitleRunes)
}

// Generator returns the content of the page's generator meta element
// (<meta name="generator" content="...">), which many content management
// systems and tools that build sites use to name themselves and often
// their version. It is read and bounded like Title, and "" when absent.
func (a Answer) Generator() string {
	doc := stripComments(a.Body)
	lower := asciiLower(doc)
	offset := 0
	for range maxMetaTags {
		start := indexTag(lower[offset:], metaOpen)
		if start < 0 {
			return ""
		}
		tagStart := offset + start + len(metaOpen)
		attrs, length := parseAttributes(doc[tagStart:])
		if strings.EqualFold(strings.TrimSpace(attrs["name"]), generatorName) {
			return safetext.Field(html.UnescapeString(attrs["content"]), MaxGeneratorRunes)
		}
		offset = tagStart + length
	}
	return ""
}

// indexTag finds the first occurrence of an opening tag marker such as
// "<title" that is a whole tag name: the next byte must end the name. It
// works on text already lowered with asciiLower.
func indexTag(lower []byte, marker string) int {
	offset := 0
	for {
		i := bytes.Index(lower[offset:], []byte(marker))
		if i < 0 {
			return -1
		}
		end := offset + i + len(marker)
		if end >= len(lower) || isTagNameEnd(lower[end]) {
			return offset + i
		}
		offset = end
	}
}

// isTagNameEnd reports whether c can follow a tag name.
func isTagNameEnd(c byte) bool {
	return c == '>' || c == '/' || isSpace(c)
}

// isSpace reports whether c is HTML white space.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// stripComments returns doc without its HTML comments, so a tag quoted in
// a comment is not taken for the real one. An unterminated comment hides
// the rest of the document, as it does in a browser.
func stripComments(doc []byte) []byte {
	if !bytes.Contains(doc, []byte(commentOpen)) {
		return doc
	}
	var out []byte
	for {
		start := bytes.Index(doc, []byte(commentOpen))
		if start < 0 {
			return append(out, doc...)
		}
		out = append(out, doc[:start]...)
		end := bytes.Index(doc[start+len(commentOpen):], []byte(commentClose))
		if end < 0 {
			return out
		}
		doc = doc[start+len(commentOpen)+end+len(commentClose):]
	}
}

// asciiLower returns a copy of b with A to Z lowered and every other byte
// unchanged, so offsets in the copy are offsets in b. (bytes.ToLower can
// change the length of non-ASCII text.)
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// decodeText returns page text as UTF-8. Text that is not valid UTF-8 is
// read as ISO 8859-1, the usual encoding of an older page; a wrong guess
// costs accented letters, never safety, because every output format
// escapes what does not print.
func decodeText(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	runes := make([]rune, len(b))
	for i, c := range b {
		runes[i] = rune(c)
	}
	return string(runes)
}

// parseAttributes reads the attributes of a tag, starting just after the
// tag name, and returns them by lower-case name together with the number
// of bytes read (up to and including the closing ">"). A quoted value may
// contain ">". The first value of a repeated attribute wins, as in HTML.
func parseAttributes(tag []byte) (attrs map[string]string, length int) {
	attrs = make(map[string]string)
	if len(tag) > maxElementBytes {
		tag = tag[:maxElementBytes]
	}
	i := 0
	for i < len(tag) {
		switch c := tag[i]; {
		case c == '>':
			return attrs, i + 1
		case isSpace(c) || c == '/':
			i++
		default:
			name, value, next := parseAttribute(tag, i)
			if _, seen := attrs[name]; !seen && name != "" {
				attrs[name] = value
			}
			i = next
		}
	}
	return attrs, len(tag)
}

// parseAttribute reads one attribute starting at tag[i] and returns its
// lower-case name, its value ("" when it has none) and the index after it.
func parseAttribute(tag []byte, i int) (name, value string, next int) {
	start := i
	for i < len(tag) && !isSpace(tag[i]) && tag[i] != '=' && tag[i] != '>' && tag[i] != '/' {
		i++
	}
	name = string(asciiLower(tag[start:i]))
	if i == start {
		// A stray "=" or similar: step over it so the scan always advances.
		return "", "", i + 1
	}
	for i < len(tag) && isSpace(tag[i]) {
		i++
	}
	if i >= len(tag) || tag[i] != '=' {
		return name, "", i
	}
	i++
	for i < len(tag) && isSpace(tag[i]) {
		i++
	}
	if i >= len(tag) {
		return name, "", i
	}
	if quote := tag[i]; quote == '"' || quote == '\'' {
		end := bytes.IndexByte(tag[i+1:], quote)
		if end < 0 {
			return name, decodeText(tag[i+1:]), len(tag)
		}
		return name, decodeText(tag[i+1 : i+1+end]), i + end + 2
	}
	start = i
	for i < len(tag) && !isSpace(tag[i]) && tag[i] != '>' {
		i++
	}
	return name, decodeText(tag[start:i]), i
}
