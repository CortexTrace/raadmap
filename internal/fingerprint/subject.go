package fingerprint

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
)

// DetailSeparator joins the statements an entry's details produce.
const DetailSeparator = "; "

// maxInfoRunes bounds the joined details of one match.
const maxInfoRunes = 200

// subject is one answer being matched. It holds the views of the answer
// the entries need, each built once on first use: the whole answer for
// most entries, and the parts of an HTTP answer for entries with a Part.
type subject struct {
	// raw is the answer as received.
	raw []byte
	// whole is the byte-per-character view of raw (see byteView).
	whole []byte
	// answer is raw read as an HTTP response; isHTTP reports whether that
	// worked, and parsed whether it has been tried.
	answer httpmsg.Answer
	isHTTP bool
	parsed bool
	// parts caches the views of each part already asked for.
	parts map[string][][]byte
}

// answers reports whether entry e is tried on this answer, which probeID
// drew: e names that probe, or e is written for ProbeErrorPage and the
// answer is an HTTP probe's with an error status.
func (s *subject) answers(e *Entry, probeID string) bool {
	if e.Probe == probeID {
		return true
	}
	return e.Probe == ProbeErrorPage && strings.HasPrefix(probeID, httpProbePrefix) && s.isErrorPage()
}

// isErrorPage reports whether the answer is an HTTP response with an
// error status.
func (s *subject) isErrorPage() bool {
	s.parse()
	return s.isHTTP && s.answer.IsError()
}

// parse reads the answer as an HTTP response, once.
func (s *subject) parse() {
	if s.parsed {
		return
	}
	s.answer, s.isHTTP = httpmsg.Parse(s.raw)
	s.parsed = true
}

// parseFor reads the answer in the message format of the probe that drew
// it, once: HTTP for an HTTP probe, and HTTP, RTSP or SIP for a probe that
// speaks RTSP or SIP, whose answers share HTTP's format.
func (s *subject) parseFor(probeID string) {
	if s.parsed {
		return
	}
	if strings.HasPrefix(probeID, httpProbePrefix) {
		s.parse()
		return
	}
	s.answer, s.isHTTP = httpmsg.ParseRelated(s.raw)
	s.parsed = true
}

// wholeView returns the byte-per-character view of the whole answer.
func (s *subject) wholeView() []byte {
	if s.whole == nil {
		s.whole = byteView(s.raw)
	}
	return s.whole
}

// find applies an entry's regex to the text the entry selects and returns
// that text with the match's group positions, or nil when it does not
// match. A header part is tried on each value of the header in turn.
func (s *subject) find(e *Entry) (text []byte, match []int) {
	if e.Part == "" {
		text = s.wholeView()
		return text, e.re.FindSubmatchIndex(text)
	}
	for _, text := range s.partViews(e) {
		if m := e.re.FindSubmatchIndex(text); m != nil {
			return text, m
		}
	}
	return nil, nil
}

// partViews returns the views of the part an entry selects: none when the
// answer is not HTTP or has no such part.
func (s *subject) partViews(e *Entry) [][]byte {
	if views, done := s.parts[e.Part]; done {
		return views
	}
	var values []string
	if field, ok := fieldParts[e.Part]; ok {
		if v, found := field.read(e.Probe, s.raw); found {
			values = []string{v}
		}
	} else if s.parseFor(e.Probe); s.isHTTP {
		switch {
		case e.Part == PartTitle:
			values = []string{s.answer.Title()}
		case e.Part == PartGenerator:
			values = []string{s.answer.Generator()}
		default:
			values = s.answer.HeaderValues(e.headerName)
		}
	}
	var views [][]byte
	for _, v := range values {
		if v != "" {
			views = append(views, byteView([]byte(v)))
		}
	}
	if s.parts == nil {
		s.parts = make(map[string][][]byte)
	}
	s.parts[e.Part] = views
	return views
}

// details runs an entry's detail patterns over the whole answer and joins
// what they report (a detail's text where its pattern is found, its
// otherwise text where it is not), bounded to maxInfoRunes.
//
// matched is the view of the part the entry matched, which a detail with
// OnPart reads instead of the whole answer.
func (s *subject) details(e *Entry, matched []byte) string {
	if len(e.Details) == 0 {
		return ""
	}
	var found []string
	for i := range e.Details {
		d := &e.Details[i]
		text := s.wholeView()
		if d.OnPart {
			text = matched
		}
		statement := clean(d.Otherwise)
		if m := d.re.FindSubmatchIndex(text); m != nil {
			statement = expand(d.re, d.Text, text, m)
		}
		if statement != "" {
			found = append(found, statement)
		}
	}
	return boundRunes(strings.Join(found, DetailSeparator), maxInfoRunes)
}

// boundRunes cuts s to at most limit characters.
func boundRunes(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return strings.TrimSpace(string(runes[:limit]))
}
