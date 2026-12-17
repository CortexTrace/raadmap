package probe

import (
	"maps"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// responsibleUsePage is the page that lists the fragile ports for readers.
const responsibleUsePage = "../../docs/RESPONSIBLE_USE.md"

// fragileTable finds the generated table on that page, and fragileRow one
// of its rows: a port or a range of ports, and the protocol.
var (
	fragileTable    = regexp.MustCompile(`(?s)<!-- fragile-ports -->\n(.*?)<!-- end fragile-ports -->`)
	fragileUDPTable = regexp.MustCompile(`(?s)<!-- fragile-udp-ports -->\n(.*?)<!-- end fragile-udp-ports -->`)
	fragileRow      = regexp.MustCompile(`(?m)^\| (\d+)(?: to (\d+))? \| ([^|]+) \|$`)
)

// TestFragilePortsDocumented holds the two tables in
// docs/RESPONSIBLE_USE.md to fragilePorts and fragileUDPPorts, port by port
// and protocol by protocol, so the page a reader is sent to by the help
// text never lists other ports than the scan spares.
func TestFragilePortsDocumented(t *testing.T) {
	checkFragileTable(t, fragileTable, FragilePorts())
	checkFragileTable(t, fragileUDPTable, FragileUDPPorts())
}

// checkFragileTable holds one generated table of the page to want.
func checkFragileTable(t *testing.T, table *regexp.Regexp, want map[int]string) {
	t.Helper()
	page, err := os.ReadFile(responsibleUsePage)
	if err != nil {
		t.Fatal(err)
	}
	block := table.FindSubmatch(page)
	if block == nil {
		t.Fatalf("%s has no table matching %s", responsibleUsePage, table)
	}
	documented := map[int]string{}
	for _, row := range fragileRow.FindAllStringSubmatch(string(block[1]), -1) {
		first, _ := strconv.Atoi(row[1])
		last := first
		if row[2] != "" {
			last, _ = strconv.Atoi(row[2])
		}
		for port := first; port <= last; port++ {
			documented[port] = strings.TrimSpace(row[3])
		}
	}
	if !maps.Equal(documented, want) {
		t.Errorf("%s lists %v, want %v", responsibleUsePage, documented, want)
	}
}
