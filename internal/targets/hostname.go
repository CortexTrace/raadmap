package targets

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file refuses a word that cannot be a host name before any resolver
// is asked about it. An expression that is no address, range or block is
// taken for a host name (see parseSpan), so a slip of the hand reaches this
// point as one: an address with a port after it, two words in one argument,
// a line pasted from somewhere else. What a resolver does with such a word
// is its own business, and some hand it to a server. The word is refused
// here, with what is wrong with it, and nothing is asked.
//
// The limits are those of the domain name system (RFC 1035, section 2.3.4):
// a name is made of labels separated by dots, a label holds from 1 to 63
// bytes, and a name holds at most 253 as it is written. The bytes allowed
// are those of a host name (RFC 1123, section 2.1), letters, digits and
// the hyphen, and the underscore, which names in use carry as well. Where a
// hyphen stands in a label is not checked: resolvers answer for names that
// begin or end a label with one.

// Limits of a DNS name as it is written.
const (
	// maxNameLength is the most bytes a name holds, a final dot left out.
	maxNameLength = 253
	// maxLabelLength is the most bytes one label holds.
	maxLabelLength = 63
	// labelSeparator stands between two labels, and may end a name that is
	// written in full ("localhost.").
	labelSeparator = "."
)

// Bytes told apart in the reason a word is refused.
const (
	// space is the ordinary space.
	space = ' '
	// deleteByte is the one ASCII control character after the printable
	// ones.
	deleteByte = 0x7f
	// firstNotASCII is the first byte of a character outside ASCII.
	firstNotASCII = 0x80
)

// checkHostName returns nil for a word that can be a DNS name, and
// otherwise an error that repeats the word and says why it cannot be one.
func checkHostName(word string) error {
	if reason := notAHostName(word); reason != "" {
		return fmt.Errorf("%s is not an address and cannot be a host name: %s", output.EchoQuoted(word), reason)
	}
	return nil
}

// notAHostName returns why a word cannot be a DNS name, or "" when it can.
// The first thing wrong with it is the reason given.
func notAHostName(word string) string {
	for i := 0; i < len(word); i++ {
		if reason := notANameByte(word[i]); reason != "" {
			return reason
		}
	}
	name := strings.TrimSuffix(word, labelSeparator)
	if len(name) > maxNameLength {
		return fmt.Sprintf("it is %d characters long, and a name holds at most %d", len(name), maxNameLength)
	}
	for _, label := range strings.Split(name, labelSeparator) {
		switch {
		case label == "":
			return "it has an empty part: a name does not begin with a dot or hold two in a row"
		case len(label) > maxLabelLength:
			return fmt.Sprintf("one of its parts between dots is %d characters long, and a part holds at most %d", len(label), maxLabelLength)
		}
	}
	return ""
}

// notANameByte returns why a byte cannot stand in a DNS name, or "" when
// it can: a letter, a digit, a hyphen, an underscore or the dot between
// two labels.
func notANameByte(b byte) string {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-', b == '_', b == labelSeparator[0]:
		return ""
	case b == space:
		return "it holds a space"
	case b < space, b == deleteByte:
		return "it holds a control character"
	case b >= firstNotASCII:
		return "it holds a character outside ASCII; write an internationalised name in its ASCII form, which begins with xn--"
	default:
		return fmt.Sprintf("it holds %s, and a name is made of letters, digits, \"-\", \"_\" and \".\"", output.EchoQuoted(string(b)))
	}
}
