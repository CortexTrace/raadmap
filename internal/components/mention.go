package components

import "strings"

// This file cuts a description into the words a component name can be, and
// says of each how it is used. A server program, a core part and a module
// count wherever their name appears: a module's name is a made-up word, and
// inside a file name ("mod_dav.c") it still places the fault in the module.
// A client program's name is often the protocol's name too, so it counts
// only where the description uses it as a program: standing on its own, and
// not in a phrase about the protocol in general.
//
// The reading is deliberately one-sided. Where it is unsure it does not
// count the client program, which leaves the match unscoped, in the main
// list.

// mention is one word of a description that could be a component name.
type mention struct {
	// word is the word, without a hyphen or underscore at either end.
	word string
	// alone reports that the word stands on its own: it has white space or
	// the punctuation of a sentence on both sides. It is false inside a
	// path ("~/.ssh/config"), a file name ("scp.c"), an address with a
	// scheme ("ssh://host") or an option ("--ssh").
	alone bool
	// general reports that the word is used in a phrase about the protocol
	// in general, not about the program of that name: it is followed by a
	// word such as "connection" or "requests", or follows "over" or "via".
	general bool
}

// namesClient reports whether the mention names a client program as a
// program.
func (m mention) namesClient() bool { return m.alone && !m.general }

// generalNouns are the words that, straight after a program's name, make
// the phrase one about the protocol or the service in general: "an ssh
// connection", "the ssh daemon", "scp requests". None of them describes a
// client program.
var generalNouns = wordSet(`access authentication channel channels
	connection connections daemon daemons handshake handshakes key keys login
	logins message messages packet packets port ports protocol protocols
	request requests server servers service services session sessions
	subsystem subsystems traffic transfer transfers transport tunnel tunnels`)

// generalPrepositions are the words that, straight before a program's name,
// make it the means of a connection and not the program at fault: "over
// ssh", "via scp".
var generalPrepositions = wordSet("over through via")

// wordSet turns a list of words separated by white space into a set.
func wordSet(list string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(list) {
		set[word] = true
	}
	return set
}

// span is one run of word characters in a text: text[start:end].
type span struct{ start, end int }

// mentions cuts text into its words and says how each is used.
func mentions(text string) []mention {
	spans := wordSpans(text)
	out := make([]mention, 0, len(spans))
	for i, s := range spans {
		raw := text[s.start:s.end]
		word := trimJoiners(raw)
		if word == "" {
			continue
		}
		m := mention{word: word}
		m.alone = word == raw && opensWord(text, s.start) && closesWord(text, s.end)
		m.general = i+1 < len(spans) && followsDirectly(text, s, spans[i+1]) && generalNouns[lower(text, spans[i+1])] ||
			i > 0 && followsDirectly(text, spans[i-1], s) && generalPrepositions[lower(text, spans[i-1])]
		out = append(out, m)
	}
	return out
}

// wordSpans finds the runs of letters, digits, hyphens and underscores in
// text. Everything else, a full stop included, ends a run.
func wordSpans(text string) []span {
	var spans []span
	start := -1
	for i := 0; i <= len(text); i++ {
		if i < len(text) && isWordByte(text[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			spans = append(spans, span{start, i})
			start = -1
		}
	}
	return spans
}

// lower returns the word of a span in lower case.
func lower(text string, s span) string {
	return strings.ToLower(text[s.start:s.end])
}

// followsDirectly reports whether word b comes straight after word a, with
// only spaces between them.
func followsDirectly(text string, a, b span) bool {
	return strings.Trim(text[a.end:b.start], " ") == "" && a.end < b.start
}

// opensWord reports whether what stands before position start lets a word
// begin there on its own: the start of the text, white space, or an opening
// bracket or quotation mark.
func opensWord(text string, start int) bool {
	if start == 0 {
		return true
	}
	switch c := text[start-1]; c {
	case '(', '[', '"', '\'', '`':
		return true
	default:
		return isSpace(c)
	}
}

// closesWord reports whether what stands at position end lets the word
// before it end on its own: the end of the text, white space, a bracket, a
// quotation mark, a comma or a semicolon, or the full stop, colon, question
// mark or exclamation mark that ends a clause, which is one followed by
// white space or by the end of the text. A full stop or colon followed by
// anything else joins the word to what follows: "scp.c", "ssh://host".
func closesWord(text string, end int) bool {
	if end == len(text) {
		return true
	}
	switch c := text[end]; c {
	case ')', ']', '(', '"', '\'', '`', ',', ';':
		return true
	case '.', ':', '?', '!':
		return end+1 == len(text) || isSpace(text[end+1])
	default:
		return isSpace(c)
	}
}

// isSpace reports whether c is white space.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// trimJoiners removes hyphens and underscores from both ends of a word.
func trimJoiners(word string) string {
	for word != "" && isJoiner(word[0]) {
		word = word[1:]
	}
	for word != "" && isJoiner(word[len(word)-1]) {
		word = word[:len(word)-1]
	}
	return word
}

// isWordByte reports whether c can be part of a component name.
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || isJoiner(c)
}

// isJoiner reports whether c joins the parts of a name: a hyphen or an
// underscore.
func isJoiner(c byte) bool {
	return c == '-' || c == '_'
}
