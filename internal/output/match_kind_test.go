package output

import (
	"strings"
	"testing"
)

// The tests below hold every format to saying how a match was made. A match
// from the product alone (MatchProduct) is the match of a record known to be
// exploited that names no release: no version was held against it, so no
// format may word it as a match from the version.

// noReleaseCondition is the condition such a match is listed under, as the
// matcher words it.
const noReleaseCondition = "the record names no release of the product, so the version was not compared"

// productMatch is a match from the product alone.
func productMatch() Vulnerability {
	return Vulnerability{ID: "CVE-2099-6001", Score: 9.0, KnownExploited: true, Match: MatchProduct, Condition: noReleaseCondition}
}

// portWith is an open port that lists the given vulnerabilities.
func portWith(list ...Vulnerability) Record {
	rec := scopedRecord()
	rec.Vulnerabilities = list
	return rec
}

// TestTextWordsAProductMatchApartFromAVersionMatch checks the readable
// report. A product match says that the version was not compared, on its own
// line, and a port that lists nothing else says nothing about version
// matches: neither on a line nor in the sentence that closes the section.
// The scan's totals still count it as not confirmed by a test.
func TestTextWordsAProductMatchApartFromAVersionMatch(t *testing.T) {
	alone := textOf(t, reportOf(portWith(productMatch())), TextOptions{})
	wantLines(t, alone, "      CVE-2099-6001  -  9.0  KNOWN EXPLOITED  product match, version not compared\n")
	wantWrapped(t, alone, "Condition: "+noReleaseCondition+".",
		"Vulnerabilities: 1 may apply, 1 known to be exploited; 1 not confirmed by a test.")
	for _, absent := range []string{"version match", "A version match is a lead"} {
		if strings.Contains(alone, absent) {
			t.Errorf("a port whose only match is from the product alone must not print %q:\n%s", absent, alone)
		}
	}

	version := Vulnerability{ID: "CVE-2099-6002", Score: 5.0, Match: MatchVersion}
	both := textOf(t, reportOf(portWith(productMatch(), version)), TextOptions{})
	wantLines(t, both, "      CVE-2099-6001  -  9.0  KNOWN EXPLOITED  product match, version not compared\n",
		"      CVE-2099-6002  -  5.0  version match, not confirmed\n")
	wantWrapped(t, both, versionMatchNote)
	if got := strings.Count(both, versionMatchWords); got != 1 {
		t.Errorf("%d lines say %q, want only the line of the match made from the version:\n%s", got, versionMatchWords, both)
	}
}

// TestMatchTextNamesEveryKind checks the words for each kind of match, and
// that a confirmed match is worded by its confirmation whatever its kind.
func TestMatchTextNamesEveryKind(t *testing.T) {
	cases := []struct {
		v    Vulnerability
		want string
	}{
		{Vulnerability{Match: MatchVersion}, "version match, not confirmed"},
		{Vulnerability{Match: MatchProduct}, "product match, version not compared"},
		{Vulnerability{Match: "probe"}, "probe match, not confirmed"},
		{Vulnerability{}, "not confirmed"},
		{Vulnerability{Match: MatchProduct, Confirmed: true}, "confirmed by a test"},
	}
	for _, c := range cases {
		if got := matchText(c.v); got != c.want {
			t.Errorf("matchText(%+v) = %q, want %q", c.v, got, c.want)
		}
	}
}

// TestMachineFormatsCarryTheKindOfMatch checks that the JSON lines and the
// XML give a product match its own value, with the condition beside it.
func TestMachineFormatsCarryTheKindOfMatch(t *testing.T) {
	report := reportOf(portWith(productMatch(), Vulnerability{ID: "CVE-2099-6002", Score: 5.0, Match: MatchVersion}))
	wantLines(t, string(render(t, FormatJSONLines, report)),
		`{"id":"CVE-2099-6001","score":9,"known_exploited":true,"match":"product","confirmed":false,"condition":"`+noReleaseCondition+`"}`,
		`{"id":"CVE-2099-6002","score":5,"match":"version","confirmed":false}`)
	wantLines(t, string(render(t, FormatXML, report)),
		`<raad:vulnerability id="CVE-2099-6001" score="9" known_exploited="true" match="product" confirmed="false" condition="`+noReleaseCondition+`">`,
		`<raad:vulnerability id="CVE-2099-6002" score="5" known_exploited="false" match="version" confirmed="false">`)
}
