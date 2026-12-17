package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/names"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// This file prepares discovery on the networks this machine is directly
// attached to, before the scan starts: it makes the finder, refuses what
// this system cannot do, and settles the targets of a run that looks for
// devices rather than for named hosts.

// namedInMessage is how many addresses a message names before it counts
// the rest.
const namedInMessage = 3

// The lookups join local network discovery to the packages that know the
// maker of a hardware address (internal/maker) and the names a device gives
// itself (internal/names). Each is a variable so that a test can put a
// scripted one in its place.
var (
	// vendorLookup names the maker of a hardware address, from the local
	// copy of the IEEE registry. It never uses the network.
	vendorLookup discover.VendorLookup = maker.Lookup
	// vendorNote returns what to tell the reader when the makers cannot be
	// looked up (the registry has not been downloaded, say), or "" when
	// they can.
	vendorNote = maker.Note
	// namesFor returns the lookup that asks the devices of one run what
	// they call themselves.
	namesFor = systemNames
)

// systemNames returns the lookup of internal/names for the run of a plan.
// It is names.Fill, which asks every source, but for two things the plan
// decides:
//
//   - A run that asked for no reverse lookup (-n) asks without reverse DNS,
//     so that the one option silences every reverse lookup of a run: the
//     scan's own, and the one a device's names would otherwise begin with.
//   - A device with a public address is asked directly (multicast DNS,
//     NetBIOS, UPnP) only when the operator named the targets. A run that
//     named none sweeps private ranges alone, and should an address outside
//     them reach the lookup all the same, the resolver is asked and the
//     device is not. The address family the run was kept to (-4, -6) does
//     not change this: only naming the targets does.
//
// The lookup is used only by a run that scans no port (--local-network,
// -sn), each device after its turn in the rate limit of the scan (see
// scan.LocalDiscovery.Names and discover.Request.Names).
func systemNames(plan *cli.Plan) discover.NameLookup {
	return resolverFor(plan).Fill
}

// resolverFor returns the resolver of names for the run of a plan, set as
// systemNames describes.
func resolverFor(plan *cli.Plan) *names.Resolver {
	resolver := &names.Resolver{AnyAddress: plan.Local.TargetsNamed, Excluded: plan.Scan.Excluded}
	if plan.DNS != nil {
		// The names addresses resolve back to are asked of the DNS servers
		// the operator named, like every other name of the run.
		resolver.DNS = plan.DNS
	}
	if plan.Scan.Reverse == scan.ReverseOff {
		resolver.Without = []string{output.NameReverseDNS}
	}
	return resolver
}

// The refusal of a local network discovery that named no target and came
// upon no address to look for, in the parts nothingFound puts together.
const (
	// nothingAnswered is what every such refusal says.
	nothingAnswered = "local network discovery found no address to look for: no IPv4 address of a private network is left to sweep, " +
		"and no IPv6 device answered"
	// orAlreadyKnown ends that sentence when the search read the neighbour
	// table, and so can say what the system already knew.
	orAlreadyKnown = " or was already known to this system"
	// knownIsNotKnown goes before the sentence of the caveat when the
	// search could not read the table. The caveat goes on after it in its
	// small form (see continued).
	knownIsNotKnown = "Whether this system already knew of one is not known: "
	// evenSo goes before the sentence of the caveat when the table was
	// read with rows passed over, which goes on in its small form too.
	evenSo = "Even so, "
	// sentenceEnd closes a sentence, and sentenceBreak parts two.
	sentenceEnd   = "."
	sentenceBreak = ". "
)

// What the refusal adds when the run named a file for its results, by how
// many files it named.
const (
	oneEmptyFile   = "The output file this run named was opened before it asked, and holds no hosts"
	manyEmptyFiles = "The output files this run named were opened before it asked, and hold no hosts"
)

// localFinder is what the command needs of local network discovery: the
// finder a scan uses, and the questions the command asks it before the scan
// starts. The Engine of internal/discover is one.
type localFinder interface {
	scan.LocalFinder
	// Own reports whether addr is one of this machine's own addresses.
	Own(addr netip.Addr) bool
	// TableError returns the reason the neighbour table cannot be read, or
	// nil when it can.
	TableError(ctx context.Context) error
	// TableReading says how the finder's readings of the neighbour table
	// have gone so far, for the report of the run (see addTableCaveats).
	TableReading() discover.TableReading
	// EchoError returns the reason echo requests cannot be sent to
	// addresses of a family, or nil when they can.
	EchoError(family discover.Family) error
	// Multicast looks for the IPv6 devices on the attached networks.
	Multicast(ctx context.Context, wait time.Duration, pace func(context.Context) error) discover.Enumeration
	// Close releases what the finder holds open.
	Close() error
}

// finderMaker makes the finder of a run from its configuration. A run uses
// systemFinder; a test passes a maker whose finder sends nothing (see
// discover.NewScripted), and so drives everything below without a network.
type finderMaker func(cfg discover.Config) localFinder

// systemFinder makes the finder that uses this machine's own sockets and
// neighbour table.
func systemFinder(cfg discover.Config) localFinder {
	return discover.New(cfg)
}

// prepareLocal makes the finder of the plan's local discovery, checks that
// this system can do what the run asked for, settles the targets the
// operator named and sets the finder in the plan's scan configuration. It
// sends nothing. It returns nil, and switches local discovery off, when the
// run has no use for a finder: host discovery is skipped, or this machine
// is attached to nothing. The caller closes the finder it is given.
//
// A neighbour method the operator named is never dropped in silence: where
// it reaches no target, or not all of them, a note says which (see
// noteUnreached).
func prepareLocal(ctx context.Context, plan *cli.Plan, scr *screen, newFinder finderMaker) (localFinder, error) {
	local := plan.Local
	if !plan.Scan.Discover || !usable(local) {
		if local.AttachedOnly {
			return nil, &cli.UsageError{Msg: "this machine is attached to no network, so local network discovery has nowhere to look"}
		}
		named := namedMethods(local)
		if plan.Scan.Discover && local.RequireEcho {
			// No target is on an attached network, so every one is sent an
			// echo request of RaadMap's own making.
			named = slices.DeleteFunc(named, func(option string) bool { return option == echoOption })
			if err := addEchoProbe(plan); err != nil {
				return nil, err
			}
		}
		if len(named) > 0 {
			plan.Notef(methodsReachNothingNote, optionsApply(named))
		}
		plan.Scan.Local = scan.LocalDiscovery{}
		return nil, nil
	}
	finder := newFinder(discover.Config{
		Networks: local.Networks,
		Loopback: local.Loopback,
		Named:    local.Interface != "",
		Vendors:  vendorLookup,
		Names:    namesFor(plan),
		Excluded: plan.Scan.Excluded,
		Logf:     scr.localLogf,
		Notef:    scr.localNotef,
	})
	if err := settleLocal(ctx, plan, finder); err != nil {
		_ = finder.Close()
		return nil, err
	}
	plan.Scan.Local.Finder = finder
	return finder, nil
}

// usable reports whether a plan has an attached network local discovery
// could use. The loopback interface's count only for a run that named the
// neighbour methods alone.
func usable(local cli.LocalPlan) bool {
	for _, n := range local.Networks {
		if !n.Loopback || local.Loopback {
			return true
		}
	}
	return false
}

// settleLocal checks that this system can do what the run asked for by
// name, and settles the targets the operator named in a run that uses the
// neighbour methods alone. Nothing is sent: the table is read, and the
// sockets for echo requests are opened.
func settleLocal(ctx context.Context, plan *cli.Plan, finder localFinder) error {
	local := plan.Local
	if local.RequireTable {
		option := "-PR"
		if local.Sweep {
			option = "--local-network"
		}
		if !finder.TableSupported() {
			return refusedf(option, "is not supported on this system: RaadMap cannot read its neighbour table here. Host discovery by connection (-PS) works on every system")
		}
		if err := finder.TableError(ctx); err != nil {
			return refusedf(option, "cannot be used: %v", err)
		}
	}
	if local.RequireEcho {
		if err := requireEcho(plan, finder); err != nil {
			return err
		}
		if elsewhere(plan, finder) {
			if err := addEchoProbe(plan); err != nil {
				return err
			}
		}
	}
	if !local.AttachedOnly {
		noteUnreached(plan, finder)
		return nil
	}
	if err := keepAttached(plan, finder); err != nil {
		return err
	}
	if len(plan.Targets) == 0 && !local.Enumerate {
		return &cli.UsageError{Msg: "local network discovery has no address left to look for: no target but this machine's own was named"}
	}
	return nil
}

// addEchoProbe adds to host discovery the echo request of RaadMap's own
// making that -PE sends a target not on an attached network, and refuses
// it beside --unprivileged, which forbids what it needs.
func addEchoProbe(plan *cli.Plan) error {
	if plan.Unprivileged {
		return refusedf(echoOption, "cannot be combined with --unprivileged for a target not on an attached network: "+
			"the echo request to such a target is a packet of RaadMap's own making, which needs special privileges")
	}
	plan.Scan.Probes = append(plan.Scan.Probes, scan.Probe{Kind: scan.ProbeEcho})
	return nil
}

// echoOption is the option of the echo request.
const echoOption = "-PE"

// choosePacketDiscovery gives a run that named no method of host discovery
// the methods of a run that may send packets of its own making
// (scan.Config.UsePacketDefault), when this machine gives it that right
// and a target is on no attached network and is not this machine's own.
// The right is found by opening the packet transport, which sends nothing,
// and closing it again. Without the right, or with every target on an
// attached network or this machine's own, where local network discovery
// and connections find what answers, the run keeps its connections to the
// discovery ports.
func choosePacketDiscovery(plan *cli.Plan, finder localFinder, open transportOpener) {
	if !plan.DefaultDiscovery || !plan.Scan.Discover || !anyElsewhere(plan, finder) {
		return
	}
	if open == nil {
		open = packet.Open
	}
	transport, err := open(func(packet.Reply) {})
	if err != nil {
		return
	}
	_ = transport.Close()
	plan.Scan.UsePacketDefault()
}

// anyElsewhere reports whether a target of the plan is on no attached
// network and is not this machine's own address. With no finder, no
// network but the loopback one is attached, and only a loopback address
// is this machine's own.
func anyElsewhere(plan *cli.Plan, finder localFinder) bool {
	if finder != nil {
		return elsewhere(plan, finder)
	}
	return slices.ContainsFunc(plan.Targets, func(t targets.Target) bool { return !t.Addr.Unmap().IsLoopback() })
}

// elsewhere reports whether a target of the plan is on no attached network
// and is not this machine's own address: such a target is sent an echo
// request of RaadMap's own making when -PE is named.
func elsewhere(plan *cli.Plan, finder localFinder) bool {
	return slices.ContainsFunc(plan.Targets, func(t targets.Target) bool {
		return !finder.Attached(t.Addr) && !finder.Own(t.Addr)
	})
}

// namedMethods lists the neighbour methods the operator named as options of
// their own: -PR for the neighbour table and its datagram, -PE for the echo
// request. A local network discovery (--local-network) names neither; it
// asks for the table as part of what it is.
func namedMethods(local cli.LocalPlan) []string {
	var named []string
	if local.RequireTable && !local.Sweep {
		named = append(named, "-PR")
	}
	if local.RequireEcho {
		named = append(named, echoOption)
	}
	return named
}

// optionsApply names the neighbour options the operator gave, with the verb
// that says where they apply: "option -PR applies", "options -PR and -PE
// apply". It goes after "The " in a note about methods that do not reach a
// target (see notes.go).
func optionsApply(options []string) string {
	return fmt.Sprintf("%s %s %s", oneOrMany(len(options), "option", "options"),
		strings.Join(options, " and "), oneOrMany(len(options), "applies", "apply"))
}

// noteUnreached says, in a run that named a neighbour method beside
// connections (-PR or -PE with -PS), which targets the method does not
// apply to. Such a run is allowed targets beyond the attached networks,
// because its connections reach them; but a target there is sent no echo
// request and no datagram, and one of this machine's own addresses is sent
// neither. An option that does nothing for a target must say so, never
// pass in silence.
func noteUnreached(plan *cli.Plan, finder localFinder) {
	named := namedMethods(plan.Local)
	if len(named) == 0 {
		return
	}
	// -PE reaches a target elsewhere with an echo request of RaadMap's own
	// making, so only the neighbour table misses it there.
	reachless := slices.DeleteFunc(slices.Clone(named), func(option string) bool { return option == echoOption })
	var own, elsewhere []netip.Addr
	for _, t := range plan.Targets {
		switch {
		case finder.Own(t.Addr):
			own = append(own, t.Addr)
		case !finder.Attached(t.Addr):
			elsewhere = append(elsewhere, t.Addr)
		}
	}
	if len(elsewhere) > 0 && len(reachless) > 0 {
		plan.Notef(methodsMissElsewhereNote,
			optionsApply(reachless), someAddresses(elsewhere, "is", "are"), oneOrMany(len(elsewhere), "is", "are"))
	}
	if len(own) > 0 {
		plan.Notef(methodsMissOwnNote,
			someAddresses(own, "is", "are"), oneOrMany(len(own), "is", "are"),
			strings.Join(named, " and "), oneOrMany(len(named), "sends", "send"), oneOrMany(len(own), "it", "them"))
	}
}

// oneOrMany returns the word that agrees with a count.
func oneOrMany(count int, one, many string) string {
	if count == 1 {
		return one
	}
	return many
}

// requireEcho refuses a run that asked for echo requests by name (-PE) when
// this system cannot send them to every address family the run reaches. The
// two families have sockets of their own, which a system allows or refuses
// separately, so each is asked about: a run of IPv6 addresses is not served
// by a system that allows echo requests for IPv4 alone.
func requireEcho(plan *cli.Plan, finder localFinder) error {
	for _, family := range echoFamilies(plan, finder) {
		if err := finder.EchoError(family); err != nil {
			return refusedf("-PE", "is refused for %s addresses: %v. Leave -PE out and RaadMap sends echo requests wherever a system allows them, and none here", family, err)
		}
	}
	return nil
}

// echoFamilies lists the address families in which a run sends echo
// requests through the unprivileged socket: those of its targets on an
// attached network and, when it goes on to look for IPv6 devices on an
// attached IPv6 network, IPv6. A target elsewhere is sent an echo request
// of RaadMap's own making, which this socket has nothing to do with.
func echoFamilies(plan *cli.Plan, finder localFinder) []discover.Family {
	reached := make(map[discover.Family]bool)
	for _, t := range plan.Targets {
		if finder.Attached(t.Addr) || finder.Own(t.Addr) {
			reached[discover.FamilyOf(t.Addr)] = true
		}
	}
	if plan.Local.Enumerate {
		for _, n := range plan.Local.Networks {
			if !n.Loopback && n.Prefix.Addr().Is6() {
				reached[discover.IPv6] = true
			}
		}
	}
	var families []discover.Family
	for _, family := range []discover.Family{discover.IPv4, discover.IPv6} {
		if reached[family] {
			families = append(families, family)
		}
	}
	return families
}

// refusedf builds the error for something the operator asked for by name
// that this system cannot do. It is a refusal, with the exit code of one.
func refusedf(option, format string, args ...any) error {
	return &cli.RefusedError{Option: option, Msg: option + " " + fmt.Sprintf(format, args...) + "."}
}

// findIPv6Devices is the one step of preparing a run that sends: in a local
// network discovery that named no target, it asks the IPv6 all-nodes group
// of each attached network which devices are there and adds them to the
// targets (see addIPv6Devices). pace waits for the rate limit of the scan
// before each request. A run that looks for no IPv6 devices (it named its
// targets, or was kept to IPv4 with -4) sends nothing here.
//
// The run is refused when it is then left with no address at all. The
// files it named for its results are open by then (the request is sent only
// once they are), so the refusal says what they hold: no hosts. It also
// says how the search read the neighbour table, when it did not read it
// whole (see nothingFound).
func findIPv6Devices(ctx context.Context, plan *cli.Plan, finder localFinder, pace func(context.Context) error) error {
	if finder == nil || !plan.Local.Enumerate {
		return nil
	}
	addIPv6Devices(ctx, plan, finder, pace)
	if len(plan.Targets) == 0 {
		return &cli.UsageError{Msg: nothingFound(plan.Outputs, finder.TableReading())}
	}
	return nil
}

// nothingFound words the refusal of a discovery that came upon no address.
//
// reading is how the readings of the neighbour table went. When the search
// could not read the table, the refusal says so, in the sentence of the
// note and of the caveat: the devices this system already knew of were not
// looked for, and that may be why nothing was found. It then makes no
// claim about what the system knew. Where the search read the table and
// rows of it were passed over, those are said for the same reason. A
// refused run writes no report, and -q silences the notes, so the refusal
// is the one place left to say it.
//
// The files a run named for its results were opened before it asked, so the
// message says that they hold no hosts: a reader who finds one empty should
// know it is no half-written report. A run that named no file has none to
// account for, and is told nothing about files.
func nothingFound(outputs []cli.Output, reading discover.TableReading) string {
	sentences := []string{nothingAnswered + orAlreadyKnown}
	switch failure := reading.SearchFailure; {
	case failure != nil:
		sentences = []string{nothingAnswered, continued(knownIsNotKnown, output.IPv6SearchTableUnread(failure.Error()))}
	case reading.UnreadRows > 0:
		sentences = append(sentences, continued(evenSo, output.NeighbourTablePartial(reading.UnreadRows)))
	}
	if files := namedFiles(outputs); files > 0 {
		sentences = append(sentences, oneOrMany(files, oneEmptyFile, manyEmptyFiles))
	}
	return joinSentences(sentences)
}

// continued makes one sentence of an opening and the sentence of a caveat.
// A caveat's sentence is kept as it stands on a line of its own, with a
// capital; after other words it takes the small first letter
// (output.MidSentence) and is otherwise the sentence of the note and of the
// report, word for word. Every message that goes on with a caveat is made
// here, so none keeps a second wording of one.
func continued(opening string, caveat output.Caveat) string {
	return opening + output.MidSentence(caveat.Text)
}

// joinSentences makes one message of sentences. Each is given with or
// without its full stop; the message has one between two sentences and
// none at its end, as every message of a mistake in the command line.
func joinSentences(sentences []string) string {
	bare := make([]string, len(sentences))
	for i, sentence := range sentences {
		bare[i] = strings.TrimSuffix(sentence, sentenceEnd)
	}
	return strings.Join(bare, sentenceBreak)
}

// namedFiles counts the outputs of a run that go to a file the operator
// named, and not to standard output.
func namedFiles(outputs []cli.Output) int {
	files := 0
	for _, out := range outputs {
		if out.Path != cli.StdoutPath {
			files++
		}
	}
	return files
}

// addIPv6Devices adds the IPv6 devices the finder comes upon to the
// targets, under the rules the plan's own targets were chosen by, and notes
// what was left out and why.
//
// An address is added only when it is on an attached network. The finder
// keeps to that already; it is checked again here because of what depends
// on it: whoever answers the all-nodes group chooses the address the answer
// comes from, and an address the operator never typed must never be able to
// stop the run or be sent to. Such an address is counted and left out,
// never refused.
func addIPv6Devices(ctx context.Context, plan *cli.Plan, finder localFinder, pace func(context.Context) error) {
	seen := finder.Multicast(ctx, plan.Scan.ConnectTimeout, pace)
	elsewhere := seen.Elsewhere
	var found []netip.Addr
	for _, addr := range seen.Found {
		switch {
		case finder.Own(addr):
		case !finder.Attached(addr):
			elsewhere++
		default:
			found = append(found, addr)
		}
	}
	if _, overLimit := plan.AddTargets(found); overLimit > 0 {
		plan.Notef(overLimitNote, overLimit)
	}
	if seen.Public > 0 {
		plan.Notef(publicNeighboursNote, seen.Public)
	}
	if elsewhere > 0 {
		plan.Notef(elsewhereNote, elsewhere)
	}
}

// keepAttached settles the targets the operator named in a run that uses
// the neighbour methods alone. This machine's own addresses are dropped,
// with a note: a machine is not its own neighbour. Any other target must be
// on an attached network, because the neighbour table holds no other
// device. Only targets the operator named come here; the addresses a run
// finds for itself are added afterwards and are never a reason to refuse it
// (see addIPv6Devices).
func keepAttached(plan *cli.Plan, finder localFinder) error {
	var kept []targets.Target
	var own, elsewhere []netip.Addr
	for _, t := range plan.Targets {
		switch {
		case finder.Own(t.Addr):
			own = append(own, t.Addr)
		case !finder.Attached(t.Addr):
			elsewhere = append(elsewhere, t.Addr)
		default:
			kept = append(kept, t)
		}
	}
	if len(elsewhere) > 0 {
		return &cli.UsageError{Msg: fmt.Sprintf(
			"the %s not on a network this machine is directly attached to, and the neighbour table holds no other device. "+
				"Name connections as well (-PS) to reach such a target, or leave the neighbour options out",
			someAddresses(elsewhere, "is", "are"))}
	}
	if len(own) > 0 {
		plan.Notef(ownLeftOutNote, someAddresses(own, "is", "are"))
	}
	plan.Targets = kept
	return nil
}

// someAddresses names the first few addresses of a list and counts the
// rest, after the word that says what they are and before the verb that
// agrees with their number: "address 10.0.0.1 is", "addresses 10.0.0.1,
// 10.0.0.2 are". It goes after "The " or "the " in a message, so that no
// sentence begins with an address (see notes.go).
func someAddresses(addrs []netip.Addr, one, many string) string {
	shown := make([]string, 0, namedInMessage)
	for _, addr := range addrs[:min(len(addrs), namedInMessage)] {
		shown = append(shown, addr.String())
	}
	text := strings.Join(shown, ", ")
	if rest := len(addrs) - len(shown); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	if len(addrs) == 1 {
		return "address " + text + " " + one
	}
	return "addresses " + text + " " + many
}

// addTableCaveats states in the report itself that the neighbour table was
// read in part, or not at all, when the finder of the run found it so. The
// finder notes that on the screen while the run goes on, but a note is gone
// when the scan ends: someone who reads only a file the run wrote must
// still learn that a device may have been missed. A run with no finder
// never read the table and has nothing to state.
//
// The caveats reach the readable report as closing notes and the JSON lines
// and the XML as entries of the run; the line form carries no notes (see
// output.Report.Caveats and docs/OUTPUT.md).
func addTableCaveats(report *output.Report, finder localFinder) {
	if finder == nil {
		return
	}
	report.Caveats = append(report.Caveats, finder.TableReading().Caveats()...)
}

// addVendorNote adds a closing note to a report that lists a hardware
// address a maker could have been named for, when the makers could not be
// looked up. Without it a reader could not tell a registry that is missing
// from an address the registry does not list.
func addVendorNote(report *output.Report) {
	if vendorNote == nil || !listsAssignedAddress(report.Stats.HostDetails) {
		return
	}
	if reason := vendorNote(); reason != "" {
		report.AddNotef(noMakersNote, reason)
	}
}

// listsAssignedAddress reports whether any host carries a hardware address
// that was not set locally, which is the kind a maker can be named for.
func listsAssignedAddress(hosts []output.Host) bool {
	for _, h := range hosts {
		if n := h.Neighbour; n != nil && n.HardwareAddress != "" && n.AddressKind != output.AddressLocal {
			return true
		}
	}
	return false
}
