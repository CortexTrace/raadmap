package main

// This file holds the words of every note the command words for itself: for
// the plan, before the scan, and for the report, after it. The notes of the
// plan's own making are in internal/cli, and the sentences of the caveats
// in internal/output. The notices that the sources of the vulnerability
// data ask a program to show are in internal/vuln (doc.go), in the sources'
// own words; the command adds those to a report as closing notes, as they
// stand (addSourceNotices).
//
// Each sentence of a note begins with a word and never with a value. A note
// is printed on a line of its own, where its first word is given a capital
// letter (output.StartOfLine), and a value in the place of that word is not
// a word: an address given a capital there would be another address. So an
// address comes after "The address", an option after "The option", and a
// count after the words that say what was counted.
//
// The command adds a note with cli.Plan.Notef or output.Report.AddNotef,
// from a constant of this file or from one of those notices (vuln.NVDNotice
// and its fellows), and in no other way. A test reads this file, the
// notices and every place in the command that adds a note: it holds each
// constant to the rule, and fails when a note is worded from anything else
// (see internal/notetest).

// Notes of local network discovery, added to the plan before the scan.
const (
	// methodsReachNothingNote is for a machine attached to no network. It
	// takes the neighbour options the operator named, with their verb
	// (see optionsApply).
	methodsReachNothingNote = "The %s only to targets on a network this machine is directly attached to, and it is attached to none: " +
		"every target is found by connection alone."
	// methodsMissElsewhereNote is for targets beyond the attached
	// networks. It takes the options with their verb, the addresses with
	// theirs (see someAddresses), and "is" or "are" again.
	methodsMissElsewhereNote = "The %s only to targets on a network this machine is directly attached to. " +
		"The %s not on one, and %s found by connection alone."
	// methodsMissOwnNote is for targets that are this machine's own
	// addresses. It takes the addresses with their verb, "is" or "are",
	// the options, "sends" or "send", and "it" or "them".
	methodsMissOwnNote = "The %s this machine's own and %s found by connection alone: " +
		"%s %s %s nothing, because a machine is not its own neighbour."
	// ownLeftOutNote is for this machine's own addresses in a run that
	// uses the neighbour methods alone. It takes the addresses with their
	// verb.
	ownLeftOutNote = "The %s this machine's own and left out: a machine is not its own neighbour."
	// overLimitNote takes the number of IPv6 devices found past the limit
	// on how many addresses a run may cover.
	overLimitNote = "The run left out %d IPv6 device(s): it already covers as many addresses as --max-targets allows."
	// publicNeighboursNote takes the number of IPv6 neighbours with public
	// addresses.
	publicNeighboursNote = "The run left out %d IPv6 neighbour(s) with public addresses; name an address as a target to include it."
	// elsewhereNote takes the number of IPv6 addresses seen that are on no
	// attached network.
	elsewhereNote = "The run left out %d IPv6 address(es) seen on the local links: " +
		"they are on no network this machine holds an address in, and the neighbour table holds no device beyond those."
)

// continuedNote is the closing note of a run that continued a scan that was
// stopped (--resume). It takes the number of addresses taken over from the
// earlier scan, the file they were read from and the number of addresses
// scanned now.
const continuedNote = "this report continues a scan that was stopped: what it says of %d address(es) was taken from %s as the earlier scan left it, " +
	"and %d address(es) were scanned now."

// noMakersNote is the closing note of a report whose hardware addresses
// name no maker because the registry could not be consulted; the reason
// follows in brackets, in the registry's own words.
const noMakersNote = "No maker is named for the hardware addresses (%s)."

// Closing notes about vulnerability matching. Each follows "Note: " in the
// readable report, where its first word is given its capital.
const (
	// noIndexNote is the one line that says how to build the index when
	// there is none.
	noIndexNote = `vulnerabilities were not matched: no local index. Build one with "raadmap vuln update".`
	// unusableIndexNote takes the reason an index could not be used.
	unusableIndexNote = "vulnerabilities were not matched: %s"
	// staleIndexNote takes the day the index was built and the number of
	// days after which one counts as old.
	staleIndexNote = "the vulnerability index was built on %s, more than %d days ago; " +
		`run "raadmap vuln update" for what has been published since.`
	// uncoveredNote takes the number of products the index was not built
	// for, and the first few of them.
	uncoveredNote = "the vulnerability index was not built for %d product(s) found here (%s); " +
		`run "raadmap vuln update" to add them.`
	// conditionedNote takes the number of matches known to be exploited
	// that are listed although their condition was not established.
	conditionedNote = "listed all the same: %d match(es) known to be exploited, each published under a condition " +
		`the scan did not establish; the "Condition" line under each says which.`
	// conditionalNote takes the number of records left out under a
	// condition the scan neither established nor ruled out.
	conditionalNote = "the report leaves out %d record(s): each is published for one edition or build of a product " +
		"or only together with another product, which the scan did not establish, or names no release. " +
		"None of them is known to be exploited: one that is would be listed with its condition."
	// ruledOutNote takes the number of records the scan ruled out, when
	// none of them is known to be exploited.
	ruledOutNote = "the scan ruled out %d record(s): each is published only for an operating system " +
		"of another family than the address's own services state; none of them is known to be exploited."
	// ruledOutExploitedNote takes the number of records the scan ruled
	// out and how many of them are known to be exploited. Such a record is
	// never absent from a report, so the note says where each is listed.
	ruledOutExploitedNote = "the scan ruled out %d record(s): each is published only for an operating system " +
		"of another family than the address's own services state; " +
		`%d of them known to be exploited, each listed under its port after "Ruled out:" with the condition ` +
		"and what ruled it out, and counted with no match."
	// truncatedNote says what the limit for one port left out of the
	// scan's results. It takes the limit, the number of ports that matched
	// more, the number of matches not listed and how many of those are
	// scoped.
	truncatedNote = "more than %d vulnerabilities matched on %d port(s), so %d match(es) are not listed in the readable report, " +
		"the JSON lines, the XML or the HTML report, %d of them client-side or needing a module. Every match known to be exploited is listed, " +
		"then the highest scores. Scan with --vuln-limit N for a longer list, or --vuln-limit 0 for every match."
)
