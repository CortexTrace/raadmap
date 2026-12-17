package main

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Flags a converted pattern may carry, as Go writes them at its start.
const (
	flagCaseless = "i"
	flagDotAll   = "s"
	flagLines    = "m"
)

// convertPattern rewrites a pattern written for a backtracking engine of
// the Perl family into the syntax of Go's regexp package (RE2), so that it
// matches the same text the way RaadMap's matcher runs it: over one
// character per byte (fingerprint.byteView), with "^" and "$" at the start
// and end of every line, as the source engines read them.
//
// What RE2 cannot do (a back-reference, a look-around) is refused with an
// error; nothing is guessed. What it spells differently is rewritten:
// "\h" becomes a hexadecimal class, "\Z" an optional line feed before the
// end, "{,n}" "{0,n}", an atomic group a plain one and a possessive
// quantifier a greedy one, and a character outside ASCII its UTF-8 bytes.
func convertPattern(pattern string, flags []string) (string, error) {
	var out strings.Builder
	inClass := false
	for i := 0; i < len(pattern); {
		r, size := utf8.DecodeRuneInString(pattern[i:])
		switch {
		case r >= utf8.RuneSelf:
			if inClass {
				return "", fmt.Errorf("a character outside ASCII inside a class")
			}
			for _, b := range []byte(pattern[i : i+size]) {
				fmt.Fprintf(&out, `\x%02x`, b)
			}
			i += size
			continue
		case r == '\\':
			n, err := convertEscape(&out, pattern[i:], inClass)
			if err != nil {
				return "", err
			}
			i += n
			continue
		case r == '[' && !inClass:
			inClass = true
			out.WriteByte('[')
			i++
			// A "]" or "^]" straight after the opening bracket is literal.
			if strings.HasPrefix(pattern[i:], "^") {
				out.WriteByte('^')
				i++
			}
			if strings.HasPrefix(pattern[i:], "]") {
				out.WriteString(`\]`)
				i++
			}
			continue
		case r == '[' && inClass && strings.HasPrefix(pattern[i:], "[:"):
			end := strings.Index(pattern[i:], ":]")
			if end < 0 {
				return "", fmt.Errorf("an unclosed class name")
			}
			out.WriteString(pattern[i : i+end+2])
			i += end + 2
			continue
		case r == ']' && inClass:
			inClass = false
		case r == '(' && !inClass:
			n, err := convertGroup(&out, pattern[i:])
			if err != nil {
				return "", err
			}
			i += n
			continue
		case r == '{' && !inClass && strings.HasPrefix(pattern[i:], "{,"):
			out.WriteString("{0,")
			i += 2
			continue
		case (r == '+') && !inClass && i > 0 && isQuantifierEnd(pattern[:i]):
			// A possessive quantifier ("a++", "a*+", "a?+", "a{2}+"): Go
			// has none, and the greedy form matches the same text in
			// every pattern where the possessive one does.
			i++
			continue
		}
		out.WriteRune(r)
		i += size
	}
	if inClass {
		return "", fmt.Errorf("an unclosed class")
	}
	prefix := ""
	for _, f := range []string{flagLines, flagCaseless, flagDotAll} {
		if containsFlag(flags, f) {
			prefix += f
		}
	}
	converted := out.String()
	if prefix != "" {
		converted = "(?" + prefix + ")" + converted
	}
	if _, err := regexp.Compile(converted); err != nil {
		return "", err
	}
	return converted, nil
}

// containsFlag reports whether flags holds f.
func containsFlag(flags []string, f string) bool {
	for _, x := range flags {
		if x == f {
			return true
		}
	}
	return false
}

// isQuantifierEnd reports whether before ends with a quantifier, so that a
// "+" after it makes the quantifier possessive. A quantifier that is itself
// escaped is not one.
func isQuantifierEnd(before string) bool {
	last := before[len(before)-1]
	if last != '+' && last != '*' && last != '?' && last != '}' {
		return false
	}
	backslashes := 0
	for j := len(before) - 2; j >= 0 && before[j] == '\\'; j-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// convertEscape writes the Go form of the escape at the start of rest and
// returns how many bytes of rest it used.
func convertEscape(out *strings.Builder, rest string, inClass bool) (int, error) {
	if len(rest) < 2 {
		return 0, fmt.Errorf("a pattern that ends in a backslash")
	}
	c := rest[1]
	switch {
	case c == 'h':
		if inClass {
			out.WriteString("0-9A-Fa-f")
		} else {
			out.WriteString("[0-9A-Fa-f]")
		}
	case c == 'H':
		if inClass {
			return 0, fmt.Errorf(`"\H" inside a class`)
		}
		out.WriteString("[^0-9A-Fa-f]")
	case c == 'Z':
		out.WriteString(`\n?\z`)
	case c >= '1' && c <= '9':
		return 0, fmt.Errorf("a back-reference")
	case c == 'k' || c == 'g' || c == 'G' || c == 'K' || c == 'R' || c == 'X' || c == 'e' || c == 'p' || c == 'P':
		return 0, fmt.Errorf(`the escape "\%c"`, c)
	case c == ' ' || c == '#' || c == '\'' || c == '"' || c == '/' || c == '<' || c == '>' || c == '@' || c == '%' || c == '=' || c == ',' || c == ':' || c == '!' || c == '&' || c == '~' || c == '`' || c == ';':
		out.WriteString(regexp.QuoteMeta(string(c)))
	default:
		out.WriteString(rest[:2])
	}
	return 2, nil
}

// convertGroup writes the opening of the group at the start of rest and
// returns how many bytes it used. Look-around is refused; an atomic group
// becomes a non-capturing one; a named group keeps its name.
func convertGroup(out *strings.Builder, rest string) (int, error) {
	switch {
	case strings.HasPrefix(rest, "(?="), strings.HasPrefix(rest, "(?!"),
		strings.HasPrefix(rest, "(?<="), strings.HasPrefix(rest, "(?<!"):
		return 0, fmt.Errorf("a look-around")
	case strings.HasPrefix(rest, "(?>"):
		out.WriteString("(?:")
		return 3, nil
	case strings.HasPrefix(rest, "(?<"):
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return 0, fmt.Errorf("an unclosed group name")
		}
		out.WriteString("(?P<" + rest[3:end] + ">")
		return end + 1, nil
	case strings.HasPrefix(rest, "(?#"):
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return 0, fmt.Errorf("an unclosed comment")
		}
		return end + 1, nil
	case strings.HasPrefix(rest, "(?"):
		// Inline flags. The source engines' "m" is Go's "s" (the dot
		// matches a line feed); their "x" has no Go form.
		end := strings.IndexAny(rest[2:], ":)")
		if end < 0 {
			return 0, fmt.Errorf("an unclosed group")
		}
		spec := rest[2 : 2+end]
		if strings.ContainsAny(spec, "xo") {
			return 0, fmt.Errorf("the flag group %q", spec)
		}
		out.WriteString("(?" + strings.ReplaceAll(spec, "m", "s") + rest[2+end:2+end+1])
		return 2 + end + 1, nil
	}
	out.WriteByte('(')
	return 1, nil
}
