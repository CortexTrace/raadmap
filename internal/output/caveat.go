package output

import "fmt"

// This file holds the caveats of a run: what can have left its results
// short of something. A note on the screen is gone when the scan ends, so a
// caveat is part of the report itself. Someone who is handed only a file
// then still learns that, for example, a device may have been missed.
//
// The text report prints each caveat among its closing notes, and the JSON
// lines and the XML document carry each as an entry of the run. The line
// form carries no notes of any kind and leaves caveats out.

// Kinds of caveat, for Caveat.Kind.
const (
	// CaveatNeighbourTablePartial marks a run in which rows of the operating
	// system's neighbour table were in a form RaadMap could not read and
	// were passed over. A device in such a row is found by its other
	// answers or not at all. Caveat.UnreadRows says how many rows at least.
	CaveatNeighbourTablePartial = "neighbour-table-partial"
	// CaveatNeighbourTableUnread marks a run in which a sweep could not read
	// the neighbour table. The devices that sweep looked for were then found
	// only by what they answered, and one that answers nothing RaadMap
	// sends is missed. Caveat.Reason says why the table could not be read.
	CaveatNeighbourTableUnread = "neighbour-table-unread"
	// CaveatIPv6SearchTableUnread marks a run whose search for IPv6 devices
	// could not read the neighbour table. The devices the system already
	// knew of were then not looked for, only those that answered the
	// all-nodes query. It says nothing of the sweeps of the run, which read
	// the table for themselves: one that could not has the caveat above.
	// Caveat.Reason says why the table could not be read.
	CaveatIPv6SearchTableUnread = "ipv6-search-table-unread"
)

// What each kind of caveat says, in RaadMap's own words. The note a run
// prints on standard error while it runs is the same sentence, so the screen
// and the report never say two different things of one fact. Each begins
// with a capital, as a sentence printed on its own does; a message that
// goes on with one after other words takes its small form from MidSentence.
const (
	// neighbourTablePartialText takes the number of rows passed over. It
	// says "at least": a run reads the table many times and the number is
	// the most any one reading passed over, so a note that gives it while
	// the run goes on stays true whatever a later reading finds.
	neighbourTablePartialText = "At least %d row(s) of the neighbour table are in a form RaadMap could not read and were passed over: " +
		"a device in one of them can be missed. The rest of the table was read."
	// neighbourTableUnreadText is followed by the reason, when one is known.
	neighbourTableUnreadText = "The neighbour table could not be read, so devices are found by their answers alone: " +
		"a device that answers nothing RaadMap sends can be missed."
	// ipv6SearchTableUnreadText is followed by the reason, when one is
	// known.
	ipv6SearchTableUnreadText = "The neighbour table could not be read, so the IPv6 devices this system already knew of " +
		"are not looked for, only those that answered the all-nodes query."
	// caveatReasonLabel goes before the reason a caveat gives.
	caveatReasonLabel = " The reason given: "
)

// Caveat is one thing that can have left the results of a run incomplete.
// It says nothing of any one host: it is a remark about the run as a whole.
type Caveat struct {
	// Kind names the caveat; see the Caveat constants. A reader that meets
	// a kind it does not know should still treat it as a caveat and show
	// Text.
	Kind string `json:"kind"`
	// UnreadRows is how many rows of the neighbour table were passed over,
	// at least: the most that any one reading of the table left out. It is
	// set for CaveatNeighbourTablePartial and zero otherwise.
	UnreadRows int `json:"unread_rows,omitempty"`
	// Reason is why the thing went wrong, in the words of whatever reported
	// it (the operating system, as a rule), when a reason is known. It is
	// set for CaveatNeighbourTableUnread and CaveatIPv6SearchTableUnread.
	Reason string `json:"reason,omitempty"`
	// Text says the caveat in a sentence, in RaadMap's own words, with the
	// reason after it when there is one. The text report prints it as a
	// closing note.
	Text string `json:"text"`
}

// NeighbourTablePartial returns the caveat of a run in which at least
// unreadRows rows of the neighbour table were passed over: the most that any
// one reading of the table left out.
func NeighbourTablePartial(unreadRows int) Caveat {
	return Caveat{
		Kind:       CaveatNeighbourTablePartial,
		UnreadRows: unreadRows,
		Text:       fmt.Sprintf(neighbourTablePartialText, unreadRows),
	}
}

// NeighbourTableUnread returns the caveat of a run in which a sweep could
// not read the neighbour table, for the reason given, and so found devices
// by their answers alone. An empty reason is left out of the sentence.
func NeighbourTableUnread(reason string) Caveat {
	return Caveat{Kind: CaveatNeighbourTableUnread, Reason: reason, Text: withReason(neighbourTableUnreadText, reason)}
}

// IPv6SearchTableUnread returns the caveat of a run whose search for IPv6
// devices could not read the neighbour table, for the reason given, and so
// did not look for the devices the system already knew of. An empty reason
// is left out of the sentence.
func IPv6SearchTableUnread(reason string) Caveat {
	return Caveat{Kind: CaveatIPv6SearchTableUnread, Reason: reason, Text: withReason(ipv6SearchTableUnreadText, reason)}
}

// withReason puts the reason a caveat gives after its sentence, or returns
// the sentence alone when no reason is known.
func withReason(sentence, reason string) string {
	if reason == "" {
		return sentence
	}
	return sentence + caveatReasonLabel + reason
}

// ClosingNotes returns the closing notes of the readable report in the
// order it prints them: the sentence of each caveat, then Notes. A caveat
// bears on how complete the results are, so it comes before a note that
// only explains them. Each note is printed on a line of its own, so each is
// given as it is printed there (PrintedNote), which is how the screen
// prints it too.
func (r Report) ClosingNotes() []string {
	notes := make([]string, 0, len(r.Caveats)+len(r.Notes))
	for _, caveat := range r.Caveats {
		notes = append(notes, PrintedNote(caveat.Text))
	}
	for _, note := range r.Notes {
		notes = append(notes, PrintedNote(note))
	}
	return notes
}
