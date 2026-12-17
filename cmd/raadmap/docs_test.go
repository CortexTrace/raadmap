package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/doclab"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// The examples of program output in the documentation are runs, not text
// written by hand. Each is what the exact command its marker names printed
// (or the file it wrote) in the documentation's laboratory: stand-in
// services on this machine's loopback address and a vulnerability index
// built from recorded answers for invented records (internal/doclab). The
// test below runs every command through this program's own entry point and
// fails when a page shows anything else, so an example cannot drift from
// what the program prints. It uses no network beyond this machine.
//
// To rewrite the examples after a change to the output:
//
//	go test ./cmd/raadmap -run DocumentedExamples -update

// update rewrites the documented examples from a fresh run.
var update = flag.Bool("update", false, "rewrite the documented examples from a fresh run")

// repositoryRoot is the top of the repository, as an absolute path. It is
// resolved once, when the package loads and the working directory is still
// this package's own. A documented command runs in a directory of its own
// (laboratory.run), so a path worked out later would be worked out from
// there and name no page at all.
var repositoryRoot = absolutePath(filepath.Join("..", ".."))

// absolutePath returns a path that stays valid wherever the test goes. A
// working directory that cannot be read is a broken machine, not a failed
// test, so it stops the package.
func absolutePath(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		panic("the repository's root cannot be resolved: " + err.Error())
	}
	return absolute
}

// examplePages records how many examples each page of the documentation
// holds, by the page's path inside the repository. A page holds exactly
// that many: a marker spelt wrongly matches nothing and an example taken
// out is gone, and either would otherwise pass unseen. A page not named
// here holds none. Change a number here when a page gains or loses an
// example on purpose.
var examplePages = map[string]int{
	"README.md":               1,
	"docs/DISCOVERY.md":       1,
	"docs/OUTPUT.md":          15,
	"docs/VENDORS.md":         2,
	"docs/VULNERABILITIES.md": 4,
}

// The pages of the documentation are the Markdown files of the repository,
// every one of them, wherever it is.
const (
	// frontPage is the page at the top that a visitor reads first.
	frontPage = "README.md"
	// versionControl is the one directory that is never read. It holds
	// the version control's own records, which are not the repository's to
	// write. Every other directory is read, those whose names begin with a
	// full stop among them, because a hosting service reads pages there.
	versionControl = ".git"
)

// pageSuffixes end the name of a page, in small letters. A name is held to
// them whatever capitals it is written in.
var pageSuffixes = []string{".md", ".markdown"}

// isPage reports whether a file of this name is a page: a Markdown file,
// by either suffix and in any capitals.
func isPage(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(pageSuffixes, func(suffix string) bool {
		return strings.HasSuffix(name, suffix)
	})
}

// documentationPages returns every page of the documentation under root, a
// copy of the repository or the repository itself, by its path inside it:
// "docs/OUTPUT.md". The pages are found among the files of the tree
// (treeFiles), never from a list, so that a page added tomorrow, in any
// folder, is held like the rest. The names are sorted.
func documentationPages(t *testing.T, root string) []string {
	t.Helper()
	var names []string
	for _, name := range treeFiles(t, root) {
		if isPage(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		t.Fatalf("no pages found under %s", root)
	}
	return names
}

// pagePath returns where a page is on disc: its name inside the repository
// under root.
func pagePath(root, name string) string {
	return filepath.Join(root, filepath.FromSlash(name))
}

// A run measures time: when it started and finished, how long it took, how
// quickly the address answered, the figures of the adaptive wait worked
// out from those answers, and how many days a certificate has left.
// Those figures differ on every run, so they are replaced, on the page and
// in the fresh run alike, before the two are compared. Nothing else is: a
// page shows the figures of the run it was last written from, and every
// other character of it must be what a run prints today.
var measuredTimes = []*regexp.Regexp{
	// The readable report. The zone after a moment is kept, so a page
	// written in another zone than the laboratory's UTC is out of date.
	regexp.MustCompile(`(?m)^(Started|Finished): \d{4}-\d\d-\d\d \d\d:\d\d:\d\d`),
	regexp.MustCompile(`(?m)^Elapsed: .*$`),
	regexp.MustCompile(`\(\S+ ms median latency\)`),
	regexp.MustCompile(`\(expires in \d+ days\)`),
	regexp.MustCompile(`\S+ ms for a shortened try`),
	regexp.MustCompile(`smoothed round trip \S+ ms, variance \S+ ms`),
	// The JSON lines: the latency of a host, the figures of its adaptive
	// wait, and on the line that opens a run the moment it started.
	regexp.MustCompile(`"latency_ms":[0-9.e+-]+`),
	regexp.MustCompile(`"(smoothed_ms|variance_ms|timeout_ms)":[0-9.e+-]+`),
	regexp.MustCompile(`"started":"[^"]*"`),
	// The XML document.
	regexp.MustCompile(`scan report, started [^>]*-->`),
	regexp.MustCompile(` (start|startstr|starttime|endtime|srtt|rttvar|to|time|timestr|elapsed|latency_ms|smoothed_ms|variance_ms|timeout_ms)="[^"]*"`),
	// The XML document's closing sentence and the line form's first and
	// last lines.
	regexp.MustCompile(`scan started .*? as:`),
	regexp.MustCompile(`done at [^;]*?(;| --)`),
	regexp.MustCompile(`scanned in [0-9.]+ seconds`),
	// The HTML report: its moments, how long the scan took and the
	// latency in the table of hosts.
	regexp.MustCompile(`<time datetime="[^"]*">[^<]*</time>`),
	regexp.MustCompile(`<dt>Elapsed</dt>\n<dd>[^<]*</dd>`),
	regexp.MustCompile(`<td class="number">[0-9.e+-]+ ms</td>`),
}

// measuredTime stands where a figure of measuredTimes was.
const measuredTime = "<measured>"

// withoutMeasuredTimes returns text with every figure of measuredTimes
// replaced.
func withoutMeasuredTimes(text string) string {
	for _, figure := range measuredTimes {
		text = figure.ReplaceAllString(text, measuredTime)
	}
	return text
}

// sameRun reports whether what a page shows and a fresh run agree in
// everything but the times a run measures.
func sameRun(shown, fresh string) bool {
	return withoutMeasuredTimes(shown) == withoutMeasuredTimes(fresh)
}

// ran is what one run of a documented command left: what it printed and the
// directory it ran in, where the files it wrote are.
type ran struct {
	stdout, dir string
}

// laboratory runs the documented commands. It holds the stand-in services,
// the recorded index, the recorded registry of hardware address blocks and
// an empty index directory, and it runs each command once however many
// examples show it.
type laboratory struct {
	t *testing.T
	// index holds the recorded index; noIndex holds none.
	index, noIndex string
	// registry holds the recorded registry of hardware address blocks.
	registry string
	// runs keeps what each command left, by the run it is (see
	// doclab.Example.Run).
	runs map[string]ran
}

// openLaboratory starts the stand-ins and builds the recorded index and the
// recorded registry. All are gone when the test ends. Reports print their
// times in the local zone, so the laboratory runs in UTC: a published
// example then shows the same zone wherever it was made, and says nothing
// of where that was.
func openLaboratory(t *testing.T) *laboratory {
	t.Helper()
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
	services, err := doclab.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(services.Close)
	lab := &laboratory{
		t:     t,
		index: filepath.Join(t.TempDir(), "index"), noIndex: t.TempDir(),
		registry: filepath.Join(t.TempDir(), "registry"),
		runs:     map[string]ran{},
	}
	if err := doclab.BuildIndex(t.Context(), lab.index); err != nil {
		t.Fatalf("building the recorded index: %v", err)
	}
	if err := doclab.BuildRegistry(t.Context(), lab.registry); err != nil {
		t.Fatalf("building the recorded registry: %v", err)
	}
	return lab
}

// programWord is the first word of every documented command.
const programWord = "raadmap"

// run runs one documented command, in a directory of its own, with the
// index its example asks for and the recorded registry, on this machine or
// on the scripted network as its example says, and returns what it left.
func (l *laboratory) run(example doclab.Example) (ran, error) {
	key := example.Run()
	if done, ok := l.runs[key]; ok {
		return done, nil
	}
	words := strings.Fields(example.Command)
	if len(words) < 2 || words[0] != programWord || strings.ContainsAny(example.Command, `"'\`) {
		return ran{}, fmt.Errorf("the example %q must be %q and plain words, with nothing quoted", example.Command, programWord)
	}
	dir := l.t.TempDir()
	l.t.Chdir(dir)
	index := l.index
	if example.NoIndex {
		index = l.noIndex
	}
	l.t.Setenv(vuln.DirEnv, index)
	l.t.Setenv(maker.DirEnv, l.registry)
	var got result
	if example.Scripted {
		var err error
		if got, err = l.onScriptedNetwork(words[1:]); err != nil {
			return ran{}, fmt.Errorf("the example %q: %w", example.Command, err)
		}
	} else {
		got = raadmap("", words[1:]...)
	}
	if got.code != exitOK {
		return ran{}, fmt.Errorf("%q exited %d: %s", example.Command, got.code, got.stderr)
	}
	l.runs[key] = ran{stdout: got.stdout, dir: dir}
	return l.runs[key], nil
}

// onScriptedNetwork runs the command on the laboratory's scripted local
// network (doclab.Networks): the machine's networks, its neighbour table,
// the devices' answers and their names are the script's, and the makers
// come from the recorded registry. Everything else is the command as it
// runs anywhere.
//
// A scripted network answers only what local network discovery asks of it,
// so a command that would open connections of its own is refused before it
// runs (see keptToTheScript).
func (l *laboratory) onScriptedNetwork(args []string) (result, error) {
	networks := func() ([]discover.Network, error) { return doclab.Networks(), nil }
	if err := keptToTheScript(args, networks); err != nil {
		return result{}, err
	}
	makers, err := maker.Load(l.registry)
	if err != nil {
		return result{}, fmt.Errorf("the recorded registry: %w", err)
	}
	defer func(vendors discover.VendorLookup, note func() string, names func(*cli.Plan) discover.NameLookup) {
		vendorLookup, vendorNote, namesFor = vendors, note, names
	}(vendorLookup, vendorNote, namesFor)
	vendorLookup, vendorNote = makers.Lookup, func() string { return "" }
	namesFor = func(*cli.Plan) discover.NameLookup { return doclab.DeviceNames }

	script := doclab.NetworkScript(time.Now())
	scripted := machine{networks: networks, finder: func(cfg discover.Config) localFinder {
		// Set here as well as through namesFor above: whatever the command
		// chose, the devices of the scripted network are asked by the
		// script and never over a real network.
		cfg.Names = doclab.DeviceNames
		engine, _ := discover.NewScripted(cfg, script)
		return engine
	}}
	var out, errOut bytes.Buffer
	code := runOn(scripted, args, strings.NewReader(""), &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}, nil
}

// keptToTheScript returns an error for a command line that would, on the
// scripted network, send something the script does not answer for: a
// connection attempt of its own, to find a host or to scan a port, or a
// reverse lookup. Such a command would reach this machine's real network
// with the addresses of the scripted one.
func keptToTheScript(args []string, networks func() ([]discover.Network, error)) error {
	opts, err := cli.Parse(args)
	if err != nil {
		return err
	}
	plan, err := cli.Build(context.Background(), opts, cli.Env{Networks: networks})
	if err != nil {
		return err
	}
	local := plan.Scan.Local
	if !plan.Scan.DiscoveryOnly || !local.SkipConnections || local.Passes != 1 || plan.Scan.Reverse != scan.ReverseOff {
		return errors.New("on the scripted network a command may only look for devices, in one pass and with no reverse lookup: " +
			"give it --local-network or the neighbour methods with -sn, --discovery-passes 1 and -n")
	}
	return nil
}

// produce returns what an example shows the whole of: what its command
// printed, or the file it names.
func (l *laboratory) produce(example doclab.Example) (string, error) {
	done, err := l.run(example)
	if err != nil || example.File == "" {
		return done.stdout, err
	}
	if example.File != filepath.Base(example.File) {
		return "", fmt.Errorf("the example of %q names the file %q; name a file in the working directory", example.Command, example.File)
	}
	raw, err := os.ReadFile(filepath.Join(done.dir, example.File))
	if err != nil {
		return "", fmt.Errorf("%q did not write the file its example shows: %w", example.Command, err)
	}
	return string(raw), nil
}

// markerForm is how a failure shows the marker that names an example's
// command.
const markerForm = `"<!-- run: ... -->"`

// examine holds every page of the documentation under root to the
// laboratory and returns what is wrong, one message for each fault: a page
// that does not hold the number of examples examplePages records, an
// example that is not what its command gives, a marker that cannot be read,
// and a page examplePages names that is not there. It returns nothing when
// every page is in order. With update it rewrites the examples that are out
// of date instead of reporting them.
func (l *laboratory) examine(root string, update bool) []string {
	l.t.Helper()
	var faults []string
	seen := map[string]bool{}
	for _, name := range documentationPages(l.t, root) {
		seen[name] = true
		found, outdated, err := doclab.Check(pagePath(root, name), l.produce, sameRun, update)
		if err != nil {
			faults = append(faults, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if want := examplePages[name]; found != want {
			faults = append(faults, fmt.Sprintf("%s holds %d examples marked %s, want %d; "+
				"a marker spelt wrongly is not read, and examplePages records how many each page holds",
				name, found, markerForm, want))
		}
		for _, old := range outdated {
			faults = append(faults, fmt.Sprintf("%s: the example of %q is not what the command gives; "+
				"run the test with -update and read the difference. %s",
				name, describe(old.Example), firstDifference(old.Example.Shown, old.Fresh)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(examplePages)) {
		if !seen[name] {
			faults = append(faults, fmt.Sprintf("examplePages names %s, which is not a page of the documentation", name))
		}
	}
	return faults
}

// TestDocumentedExamplesAreRuns keeps every example in the documentation
// equal to what its command gives in the laboratory, the times a run
// measures aside, and every page to the number of examples it is recorded
// as holding. With -update it rewrites the examples that are out of date.
func TestDocumentedExamplesAreRuns(t *testing.T) {
	for _, fault := range openLaboratory(t).examine(repositoryRoot, *update) {
		t.Error(fault)
	}
}

// firstDifference says where what a page shows and a fresh run first part,
// the times a run measures aside: the line's number in the block and the
// line on each side.
func firstDifference(shown, fresh string) string {
	page := strings.Split(withoutMeasuredTimes(shown), "\n")
	run := strings.Split(withoutMeasuredTimes(fresh), "\n")
	for i := range max(len(page), len(run)) {
		var onPage, inRun string
		if i < len(page) {
			onPage = page[i]
		}
		if i < len(run) {
			inRun = run[i]
		}
		if onPage != inRun {
			return fmt.Sprintf("They first differ at line %d of the block.\nThe page shows: %s\nThe run gives:  %s",
				i+1, shorten(onPage), shorten(inRun))
		}
	}
	return "They differ only in the line break at the end."
}

// differenceWidth is how much of a differing line a failure prints; a JSON
// line can run to thousands of characters.
const differenceWidth = 300

// shorten cuts a line to differenceWidth.
func shorten(line string) string {
	if len(line) <= differenceWidth {
		return line
	}
	return line[:differenceWidth] + " [...]"
}

// describe names an example in a message: its command and, when it shows a
// file, the file.
func describe(example doclab.Example) string {
	if example.File == "" {
		return example.Command
	}
	return example.Command + " (the file " + example.File + ")"
}

// refusedBlocks returns one message for every block, on any page of the
// documentation under root, that is neither the block of an example nor
// input a reader types or writes (doclab.Refused): such a block is text
// nobody holds to a run. Each message gives the page, the line and the
// reason.
func refusedBlocks(t *testing.T, root string) []string {
	t.Helper()
	var faults []string
	for _, name := range documentationPages(t, root) {
		for _, refusal := range doclab.Refused(readPage(t, root, name)) {
			faults = append(faults, fmt.Sprintf("%s, line %d: %s", name, refusal.Line, refusal.Reason))
		}
	}
	return faults
}

// TestEveryBlockIsAnExampleOrInput fails for a block, on any page of the
// documentation, that is neither the block of an example nor input of the
// kind its fence names. However such a block is fenced or indented, it is
// where program output written by hand would stand unheld.
func TestEveryBlockIsAnExampleOrInput(t *testing.T) {
	for _, fault := range refusedBlocks(t, repositoryRoot) {
		t.Error(fault)
	}
}

// readPage returns one page of the documentation under root by its name
// inside the repository.
func readPage(t *testing.T, root, name string) string {
	t.Helper()
	raw, err := os.ReadFile(pagePath(root, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// shownExamples returns what a page of the repository shows for each of its
// examples, by the command and, for an example that shows a file, the file
// (see describe).
func shownExamples(t *testing.T, name string) map[string]string {
	t.Helper()
	examples, err := doclab.Examples(readPage(t, repositoryRoot, name))
	if err != nil {
		t.Fatal(err)
	}
	shown := map[string]string{}
	for _, example := range examples {
		shown[describe(example)] = example.Shown
	}
	return shown
}

// The two runs the examples of docs/OUTPUT.md show: a scan of this machine,
// and a local network discovery on the scripted network.
const (
	outputPage       = "docs/OUTPUT.md"
	exampleScan      = "raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1"
	exampleDiscovery = "raadmap -n --discovery-passes 1 --local-network -oA devices " + doclab.NetworkTargets
)

// exampleReport returns the readable report docs/OUTPUT.md shows, which
// TestDocumentedExamplesAreRuns holds to a run.
func exampleReport(t *testing.T) string {
	t.Helper()
	report, ok := shownExamples(t, outputPage)[exampleScan]
	if !ok {
		t.Fatalf("%s has no example of %q", outputPage, exampleScan)
	}
	return report
}

// flatExample joins the words of a text with single spaces and replaces the
// times a run measures, so that a quotation is found whatever line it wraps
// on and whichever run the page was written from.
func flatExample(text string) string {
	// The times are replaced before the lines are joined, since some of
	// their patterns match a whole line, and again after, since a figure
	// and its words may wrap onto two lines.
	return withoutMeasuredTimes(strings.Join(strings.Fields(withoutMeasuredTimes(text)), " "))
}

// TestDocumentedExamplesShowEveryKindOfEntry holds the laboratory to its
// purpose. Between them the examples show every kind of entry the pages
// explain; a stand-in, a recorded answer or a device of the scripted network
// that lost one would leave the documentation without an example of it.
func TestDocumentedExamplesShowEveryKindOfEntry(t *testing.T) {
	report := exampleReport(t)
	scan := shownExamples(t, outputPage)
	lines, document := scan[exampleScan+" (the file scan.jsonl)"], scan[exampleScan+" (the file scan.xml)"]
	devices, deviceLines := scan[exampleDiscovery], scan[exampleDiscovery+" (the file devices.jsonl)"]
	deviceDocument, deviceForm := scan[exampleDiscovery+" (the file devices.xml)"], scan[exampleDiscovery+" (the file devices.grep)"]
	lookups := shownExamples(t, "docs/VULNERABILITIES.md")
	plain := lookups["raadmap vuln lookup OpenSSH 9.6p1"]
	onDebian := lookups["raadmap vuln lookup -os Debian OpenSSH 9.6p1"]
	limited := lookups["raadmap vuln lookup -limit 2 OpenSSH 9.6p1"]
	for what, shown := range map[string]bool{
		"scan: a match known to be exploited":               strings.Contains(report, "KNOWN EXPLOITED"),
		"scan: a match listed under a condition":            strings.Contains(report, "Condition: applies only on Alpine, which this scan did not"),
		"scan: a match from the product alone":              strings.Contains(report, "product match, version not compared  for Jenkins"),
		"scan: the condition of a record with no release":   strings.Contains(flatExample(report), "Condition: the record names no release of the product, so the version was not compared."),
		"scan: a client-side match":                         strings.Contains(report, "Client-side: "),
		"scan: a match that needs a module":                 strings.Contains(report, "Needs a module: "),
		"scan: a list that the limit cut":                   strings.Contains(report, "and 2 more, 1 of them client-side or needing a module"),
		"scan: a record ruled out by its own port":          strings.Contains(flatExample(report), "ruled out because the service on this port states Ubuntu."),
		"scan: a record ruled out by another port":          strings.Contains(flatExample(report), "ruled out because port 20022 of this address states Ubuntu."),
		"scan: a front server":                              strings.Contains(report, "Front server: "),
		"scan: a product named on a port that names two":    strings.Contains(report, "for nginx") && strings.Contains(report, "for Jenkins"),
		"scan: a service that was not identified":           strings.Contains(report, "Not identified"),
		"scan: a post-quantum key exchange":                 strings.Contains(report, "(post-quantum)"),
		"scan: the closing notes":                           strings.Contains(report, "\nNote: "),
		"scan: the note of the records left out":            strings.Contains(report, "\nNote: The report leaves out 1 record(s): "),
		"scan: the note of the records ruled out":           strings.Contains(report, "\nNote: The scan ruled out 3 record(s): "),
		"JSON lines: a port's count of records left out":    strings.Contains(lines, `"conditional":1,`),
		"JSON lines: a port's count of records ruled out":   strings.Contains(lines, `"ruled_out_total":2,"ruled_out_known_exploited":1`),
		"XML: a port's counts of records not matched":       strings.Contains(document, `conditional="1" ruled_out_total="1" ruled_out_known_exploited="1">`),
		"XML: the scan's counts of records not matched":     strings.Contains(document, `conditional="1" ruled_out_total="3" ruled_out_known_exploited="2"></raad:totals>`),
		"scan: the stated operating system":                 strings.Contains(report, "\nOperating system: Ubuntu"),
		"discovery: a device that answered an echo request": strings.Contains(devices, "Found by: echo, neighbour-table (interface en0)"),
		"discovery: a randomised hardware address":          strings.Contains(flat(devices), "(set locally or randomised, so it names no maker)"),
		"discovery: the names a device gives itself":        strings.Contains(devices, "Device names: lab-printer.local (mdns), LABPRINTER (netbios)"),
		"discovery: a device's maker and model":             strings.Contains(devices, "Device: maker Example Networks, model Lab Printer 9"),
		"discovery: a device held from before the scan":     strings.Contains(devices, "Found by: neighbour-cache (interface en0)"),
		"discovery: an address nothing is at":               strings.Contains(devices, "Scan report for 192.0.2.5\nHost did not answer.\n"),
		"discovery: the table of devices":                   strings.Contains(devices, "\nDevices on the local network\nADDRESS "),
		"discovery: a caveat of the run":                    strings.Contains(devices, "\nNote: At least 2 row(s) of the neighbour table"),
		"JSON lines: a device's neighbour":                  strings.Contains(deviceLines, `"neighbour":{"hardware_address":"00:00:5e:00:53:01"`),
		"JSON lines: a caveat's line":                       strings.Contains(deviceLines, `{"record":"caveat","kind":"neighbour-table-partial","unread_rows":2,`),
		"XML: a device's neighbour":                         strings.Contains(deviceDocument, `<raad:neighbour hardware_address="00:00:5e:00:53:01"`),
		"XML: a caveat of the run":                          strings.Contains(deviceDocument, `<raad:caveat kind="neighbour-table-partial" unread_rows="2"`),
		"line form: the status line of an address":          strings.Contains(deviceForm, "Host: 192.0.2.4 ()\tStatus: Down\n"),
		"line form: how a device was found":                 strings.Contains(deviceForm, "\tFound By: echo; neighbour-table\n"),
		"lookup: a match known to be exploited":             strings.Contains(plain, "known exploited"),
		"lookup: a match listed under a condition":          strings.Contains(plain, "Condition: applies only on Alpine, which was not named."),
		"lookup: a client-side match":                       strings.Contains(plain, "Client-side: "),
		"lookup: a record left out":                         strings.Contains(plain, "Left out: 1 published"),
		"lookup: a record ruled out, listed":                strings.Contains(onDebian, "Condition: applies only on Windows; ruled out because -os names Debian."),
		"lookup: the count of records ruled out":            strings.Contains(onDebian, "Ruled out: 2 published"),
		"lookup: a list that a limit cut":                   strings.Contains(limited, "Not listed: "),
		"lookup: the index's invented building time":        strings.Contains(plain, "index built "+doclab.Built.UTC().Format("2006-01-02 15:04:05 UTC")),
	} {
		if !shown {
			t.Errorf("the documentation's examples no longer show %s", what)
		}
	}
}
