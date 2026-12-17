package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// pyAssignments reads the top-level assignments of a Python module whose
// values are literals (dictionaries, lists, strings, byte strings,
// numbers, True, False, None) and returns them by name, with the comments
// the module attaches to each value. An assignment whose value is not such
// a literal is skipped. It is enough to read a table of signatures kept as
// Python data, and runs no Python.
func pyAssignments(src string) (map[string]any, pyNotes) {
	out := make(map[string]any)
	notes := make(pyNotes)
	for _, m := range pyAssignment.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		p := &pyParser{src: src, pos: m[1], notes: make(pyNotes), path: []string{name}, last: name}
		v, err := p.value()
		if err != nil {
			continue
		}
		out[name] = v
		for k, c := range p.notes {
			notes[k] = append(notes[k], c...)
		}
	}
	return out, notes
}

// pyAssignment finds "NAME = " at the start of a line.
var pyAssignment = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)\s*=\s*`)

// pyNotes are the comments a module attaches to the values of its tables,
// by the path of each value: the assignment's name, then each dictionary
// key and list position leading to it, joined by pathSep. A comment on a
// line of its own belongs to the item that follows it in its table, and a
// comment that ends a line to the item that line holds. A collection says
// in such comments where a value came from.
type pyNotes map[string][]string

// pathSep joins the parts of a value's path; it cannot occur in a key.
const pathSep = "\x00"

// of returns every comment along a path, from the table's own down to the
// value's, joined by semicolons.
func (n pyNotes) of(path []string) string {
	var out []string
	for i := range path {
		out = append(out, n[strings.Join(path[:i+1], pathSep)]...)
	}
	return strings.Join(out, "; ")
}

// pyParser reads one literal.
type pyParser struct {
	src string
	pos int
	// notes collects the comments, path is where the parser is in the
	// literal, pending holds the comments on lines of their own still
	// waiting for their item, last is the path of the item a comment that
	// ends the current line belongs to, and lineEnded reports that a line
	// has ended since that item began.
	notes     pyNotes
	path      []string
	pending   []string
	last      string
	lineEnded bool
}

// skip passes white space and comments, keeping each comment for the
// item it belongs to.
func (p *pyParser) skip() {
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == '\n':
			p.lineEnded = true
			p.pos++
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '#':
			start := p.pos
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
			p.keepComment(strings.TrimSpace(strings.TrimLeft(p.src[start:p.pos], "#")))
		default:
			return
		}
	}
}

// keepComment files one comment: with the item its line holds when it ends
// that line, or as pending for the next item when it stands alone.
func (p *pyParser) keepComment(text string) {
	if text == "" || p.notes == nil {
		return
	}
	if !p.lineEnded && p.last != "" {
		p.notes[p.last] = append(p.notes[p.last], text)
		return
	}
	p.pending = append(p.pending, text)
}

// enter starts the item at key within the current table: it takes the
// pending comments and becomes the item a comment ending its line belongs
// to. leave returns to the table.
func (p *pyParser) enter(key string) {
	p.path = append(p.path, key)
	at := strings.Join(p.path, pathSep)
	if len(p.pending) > 0 && p.notes != nil {
		p.notes[at] = append(p.notes[at], p.pending...)
	}
	p.pending = nil
	p.last, p.lineEnded = at, false
}

// leave ends the item enter started; a comment later on the line where it
// ends still belongs to it.
func (p *pyParser) leave() {
	p.last, p.lineEnded = strings.Join(p.path, pathSep), false
	p.path = p.path[:len(p.path)-1]
}

// closeTable drops the comments left pending at the end of a table: they
// introduce no item of it, and none of the table after it.
func (p *pyParser) closeTable() {
	p.pending = nil
}

// value reads one literal.
func (p *pyParser) value() (any, error) {
	p.skip()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("end of input")
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.dict()
	case c == '[' || c == '(':
		return p.list()
	case c == '\'' || c == '"':
		return p.str(false)
	case (c == 'b' || c == 'r') && p.pos+1 < len(p.src) && (p.src[p.pos+1] == '\'' || p.src[p.pos+1] == '"'):
		raw := c == 'r'
		p.pos++
		s, err := p.str(raw)
		return s, err
	case strings.HasPrefix(p.src[p.pos:], "True"):
		p.pos += 4
		return true, nil
	case strings.HasPrefix(p.src[p.pos:], "False"):
		p.pos += 5
		return false, nil
	case strings.HasPrefix(p.src[p.pos:], "None"):
		p.pos += 4
		return nil, nil
	case c == '-' || (c >= '0' && c <= '9'):
		start := p.pos
		p.pos++
		for p.pos < len(p.src) && strings.IndexByte("0123456789.eE_xabcdefABCDEF", p.src[p.pos]) >= 0 {
			p.pos++
		}
		f, err := strconv.ParseFloat(strings.ReplaceAll(p.src[start:p.pos], "_", ""), 64)
		return f, err
	}
	return nil, fmt.Errorf("not a literal at %d", p.pos)
}

// dict reads a dictionary with string keys.
func (p *pyParser) dict() (any, error) {
	p.pos++
	out := map[string]any{}
	for {
		p.skip()
		if p.pos < len(p.src) && p.src[p.pos] == '}' {
			p.pos++
			p.closeTable()
			return out, nil
		}
		k, err := p.value()
		if err != nil {
			return nil, err
		}
		key, ok := k.(string)
		if !ok {
			return nil, fmt.Errorf("a key that is not a string")
		}
		p.enter(key)
		p.skip()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, fmt.Errorf("no colon after a key")
		}
		p.pos++
		v, err := p.value()
		p.leave()
		if err != nil {
			return nil, err
		}
		out[key] = v
		p.skip()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
		}
	}
}

// list reads a list or a tuple.
func (p *pyParser) list() (any, error) {
	closing := byte(']')
	if p.src[p.pos] == '(' {
		closing = ')'
	}
	p.pos++
	var out []any
	for {
		p.skip()
		if p.pos < len(p.src) && p.src[p.pos] == closing {
			p.pos++
			p.closeTable()
			return out, nil
		}
		p.enter(strconv.Itoa(len(out)))
		v, err := p.value()
		p.leave()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skip()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
		}
	}
}

// str reads a quoted string, decoding the escapes Python strings and byte
// strings use, and joins adjacent quoted strings as Python does.
func (p *pyParser) str(raw bool) (any, error) {
	var b strings.Builder
	for {
		quote := p.src[p.pos]
		p.pos++
		for {
			if p.pos >= len(p.src) {
				return nil, fmt.Errorf("an unclosed string")
			}
			c := p.src[p.pos]
			if c == quote {
				p.pos++
				break
			}
			if c == '\\' && !raw && p.pos+1 < len(p.src) {
				n, err := p.escape(&b)
				if err != nil {
					return nil, err
				}
				p.pos += n
				continue
			}
			b.WriteByte(c)
			p.pos++
		}
		save, ended := p.pos, p.lineEnded
		p.skipQuietly()
		if p.pos < len(p.src) && (p.src[p.pos] == '\'' || p.src[p.pos] == '"') {
			continue
		}
		p.pos, p.lineEnded = save, ended
		return b.String(), nil
	}
}

// skipQuietly passes white space and comments without keeping them, to
// look ahead for a string joined to the one just read.
func (p *pyParser) skipQuietly() {
	notes := p.notes
	p.notes = nil
	p.skip()
	p.notes = notes
}

// escape writes the character of the escape at p.pos and returns its
// length.
func (p *pyParser) escape(b *strings.Builder) (int, error) {
	c := p.src[p.pos+1]
	switch c {
	case 'n':
		b.WriteByte('\n')
	case 'r':
		b.WriteByte('\r')
	case 't':
		b.WriteByte('\t')
	case '0':
		b.WriteByte(0)
	case '\\', '\'', '"':
		b.WriteByte(c)
	case 'x':
		if p.pos+4 > len(p.src) {
			return 0, fmt.Errorf("a short \\x escape")
		}
		v, err := strconv.ParseUint(p.src[p.pos+2:p.pos+4], 16, 8)
		if err != nil {
			return 0, err
		}
		b.WriteByte(byte(v))
		return 4, nil
	default:
		b.WriteByte('\\')
		b.WriteByte(c)
	}
	return 2, nil
}
