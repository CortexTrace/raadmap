package output

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// deviceRows returns the rows of the table of devices in a text report,
// without its title, its heading and the line that counts them.
func deviceRows(t *testing.T, text string) []string {
	t.Helper()
	_, table, found := strings.Cut(text, "\n"+devicesTitle+"\n")
	if !found {
		t.Fatalf("the report has no table of devices:\n%s", text)
	}
	lines := strings.Split(table, "\n")
	var rows []string
	for _, line := range lines[1:] {
		if strings.Contains(line, " listed; ") {
			return rows
		}
		rows = append(rows, line)
	}
	t.Fatalf("the table of devices has no closing count:\n%s", table)
	return nil
}

func TestTextReportDescribesEachDevice(t *testing.T) {
	text := textOf(t, devicesReport(), TextOptions{})
	wantLines(t, text,
		"Hardware address: 00:00:5e:00:53:01 (Example Networks)",
		"Found by: echo, neighbour-table (interface en0)",
		"Hardware address: 02:00:5e:00:53:2a (set locally or randomised, so it names no maker)",
		"Device names: lab-printer.local (mdns), LABPRINTER (netbios)",
		"Device: maker Example Networks, model Lab Printer 9",
		"Services announced: _ipp._tcp, _http._tcp",
		"Workgroup: LAB",
		"Host did not answer. Its hardware address was in this system's neighbour table from before the scan,",
		"4 devices listed; 3 answered during the scan, 1 did not and is known only from this system's",
		"RaadMap done: 5 addresses scanned (3 up), no port scanned.",
	)
	rows := deviceRows(t, text)
	if len(rows) != 4 {
		t.Fatalf("%d rows in the table of devices, want one for each of the 4 addresses with a neighbour:\n%s", len(rows), strings.Join(rows, "\n"))
	}
	want := "192.0.2.3  00:00:5e:00:53:03  Example Networks  en0        3.2 ms   datagram, neighbour-table  lab-printer.local, LABPRINTER"
	if rows[2] != want {
		t.Errorf("row of the printer:\n got %q\nwant %q", rows[2], want)
	}
	if !strings.Contains(rows[1], "(set locally)") {
		t.Errorf("a randomised address should say it names no maker: %q", rows[1])
	}
}

func TestAReportWithNoNeighbourHasNoTableOfDevices(t *testing.T) {
	plain := Report{Stats: Stats{Hosts: 1, HostDetails: []Host{{IP: "192.0.2.1", Up: true}}}}
	if text := textOf(t, plain, TextOptions{}); strings.Contains(text, devicesTitle) {
		t.Error("a scan that found no device on the local network printed the table of devices")
	}
}

// TestAHeldDeviceKeepsItsHeading checks that an address the operating system
// remembers is described even when the addresses with nothing to say are
// too many to list.
func TestAHeldDeviceKeepsItsHeading(t *testing.T) {
	r := devicesReport()
	for i := range DefaultMaxSilentHosts + 1 {
		r.Stats.HostDetails = append(r.Stats.HostDetails, Host{IP: fmt.Sprintf("192.0.2.%d", 100+i)})
	}
	r.Stats.Hosts = len(r.Stats.HostDetails)
	text := textOf(t, r, TextOptions{})
	wantLines(t, text, "Scan report for 192.0.2.4",
		"Not listed: 12 addresses that did not answer; the JSON lines and XML reports list every one.")
	if strings.Contains(text, "Scan report for 192.0.2.5") {
		t.Error("an address with nothing to say was listed although there were too many of them")
	}
}

func TestReasonsSayHowADeviceAnswered(t *testing.T) {
	text := textOf(t, devicesReport(), TextOptions{Reasons: true})
	wantLines(t, text,
		"Host is up: it answered an echo request (1.84 ms median latency).",
		"Host is up: it answered address resolution.",
		"Host is up: it answered a datagram (3.2 ms median latency).",
	)
}

// TestAPortAnswerOutranksTheNeighbour checks that the reason an address is
// up stays a port's answer when it has one, in the text and in the XML.
func TestAPortAnswerOutranksTheNeighbour(t *testing.T) {
	h := Host{IP: "192.0.2.1", Up: true, Closed: 3, Neighbour: &Neighbour{Methods: []string{MethodNeighbourTable}}}
	if got := upReason(ScanConnect, h); got != "a port refused a connection" {
		t.Errorf("upReason = %q", got)
	}
	if got := xmlStatusOf(ScanConnect, h); got.Reason != xmlReasonRefused {
		t.Errorf("XML reason = %q", got.Reason)
	}
	h.Closed = 0
	if got := xmlStatusOf(ScanConnect, h); got.State != xmlHostUp || got.Reason != MethodNeighbourTable {
		t.Errorf("XML status of a device only the neighbour table shows = %+v", got)
	}
	h.Neighbour.Methods = []string{MethodConnection}
	if got := xmlStatusOf(ScanConnect, h); got.Reason != xmlReasonRefused {
		t.Errorf("XML reason of a device found by connection alone = %q", got.Reason)
	}
}

func TestLocalAnswerSkipsWhatIsNoAnswer(t *testing.T) {
	cases := []struct {
		methods []string
		want    string
	}{
		{nil, ""},
		{[]string{MethodNeighbourCache}, ""},
		{[]string{MethodConnection}, ""},
		{[]string{MethodConnection, MethodEcho, MethodNeighbourTable}, MethodEcho},
		{[]string{MethodNeighbourCache, MethodMulticast}, MethodMulticast},
	}
	for _, c := range cases {
		if got := localAnswer(&Neighbour{Methods: c.methods}); got != c.want {
			t.Errorf("localAnswer(%v) = %q, want %q", c.methods, got, c.want)
		}
	}
	if localAnswer(nil) != "" || heldFromEarlier(nil) {
		t.Error("an address with no neighbour answered nothing and is not held")
	}
}

func TestLineFormCarriesTheHardwareAddress(t *testing.T) {
	lines := grepLines(t, devicesReport())
	want := []string{
		"Host: 192.0.2.1 (gateway.lab.test)\tStatus: Up",
		"Host: 192.0.2.1 (gateway.lab.test)\tHardware Address: 00:00:5e:00:53:01 (Example Networks)\tFound By: echo; neighbour-table",
		"Host: 192.0.2.2 ()\tStatus: Up",
		"Host: 192.0.2.2 ()\tHardware Address: 02:00:5e:00:53:2a ()\tFound By: neighbour-table",
	}
	if got := lines[1:5]; !slices.Equal(got, want) {
		t.Errorf("lines of the gateway and of a device with no known maker:\n got %q\nwant %q", got, want)
	}
	// An address nothing is at has its status line and no other.
	if want := "Host: 192.0.2.5 ()\tStatus: Down"; lines[len(lines)-2] != want {
		t.Errorf("line of an address nothing is at:\n got %q\nwant %q", lines[len(lines)-2], want)
	}
}

func TestJSONHostLineCarriesTheNeighbour(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(renderLines(t, devicesReport()))), "\n")
	var printer struct {
		IP        string     `json:"ip"`
		Neighbour *Neighbour `json:"neighbour"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &printer); err != nil {
		t.Fatal(err)
	}
	want := devicesReport().Stats.HostDetails[2].Neighbour
	if printer.IP != "192.0.2.3" || printer.Neighbour == nil || printer.Neighbour.HardwareAddress != want.HardwareAddress ||
		len(printer.Neighbour.Names) != 2 || printer.Neighbour.Names[1] != want.Names[1] || printer.Neighbour.Model != want.Model {
		t.Errorf("neighbour read back from the JSON line = %+v", printer.Neighbour)
	}
	if strings.Contains(lines[4], "neighbour") {
		t.Errorf("an address with no neighbour should have no such key: %s", lines[4])
	}
}

// forgedDevice is a device whose every text tries to add a row to the table
// of devices, a heading to the report, a field to the line form and an
// element to the XML document.
func forgedDevice() *Neighbour {
	const forged = "x\n192.0.2.99  00:00:5e:00:53:99  Forged\nScan report for forged\tStatus: Up\tHardware Address: ff:ff:ff:ff:ff:ff (forged)" +
		`"/><raad:neighbour hardware_address="ff:ff:ff:ff:ff:ff"/>` + "\x1b[2J"
	return &Neighbour{
		HardwareAddress: forged, AddressKind: forged, Vendor: forged, Interface: forged,
		Methods: []string{forged, forged}, Names: []DeviceName{{Name: forged, Source: forged}},
		Maker: forged, Model: forged, Services: []string{forged}, Workgroup: forged,
	}
}

// TestDeviceTextCannotForgeARowAFieldOrAnElement feeds every field of a
// Neighbour with text that imitates each format and checks that each format
// still holds exactly the devices the report holds.
func TestDeviceTextCannotForgeARowAFieldOrAnElement(t *testing.T) {
	r := devicesReport()
	r.Stats.HostDetails[0].Neighbour = forgedDevice()
	r.Stats.HostDetails[0].ReverseNames = []string{"a\n192.0.2.98  forged"}

	for _, options := range textOptionSets {
		var buf strings.Builder
		if err := WriteText(&buf, r, options); err != nil {
			t.Fatal(err)
		}
		assertPrintable(t, []byte(buf.String()), "\n")
		if rows := deviceRows(t, buf.String()); len(rows) != 4 {
			t.Errorf("options %+v: %d rows in the table of devices, want 4", options, len(rows))
		}
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(line, "192.0.2.9") || strings.HasPrefix(line, "Scan report for forged") {
				t.Errorf("options %+v: a device's text began a line of its own: %q", options, line)
			}
		}
	}

	grep := grepLines(t, r)
	// Five status lines, and a second line for each of the four addresses
	// with a hardware address.
	status, detail := statusLines(grep)
	if len(status) != len(r.Stats.HostDetails) || len(detail) != 4 {
		t.Fatalf("the line form has %d status lines and %d others for %d addresses", len(status), len(detail), len(r.Stats.HostDetails))
	}
	forged := grep[1] + "\n" + grep[2]
	for _, label := range []string{"Status: ", "Hardware Address: ", "Found By: "} {
		if got := strings.Count(forged, label); got != 1 {
			t.Errorf("%q appears %d times on the forged device's lines: %q", label, got, forged)
		}
	}

	var run struct {
		Hosts []struct {
			Detail struct {
				Neighbours []fullNeighbour `xml:"neighbour"`
			} `xml:"hostdetail"`
		} `xml:"host"`
	}
	out := render(t, FormatXML, r)
	assertPrintable(t, out, "\n")
	if err := xml.Unmarshal(out, &run); err != nil {
		t.Fatalf("the XML document does not parse: %v", err)
	}
	if len(run.Hosts) != len(r.Stats.HostDetails) || len(run.Hosts[0].Detail.Neighbours) != 1 {
		t.Errorf("hostile device text added or removed an element: %d hosts, %d neighbours on the first",
			len(run.Hosts), len(run.Hosts[0].Detail.Neighbours))
	}
}
