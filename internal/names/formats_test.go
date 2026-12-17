package names

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// TestADeviceNameReadsBackInEveryFormat reads a multicast DNS name and a
// UPnP friendly name that each hold a control character the device sent
// and, after it, the characters a device types to look like its escape.
// Every report format must tell the two apart, as docs/OUTPUT.md section 1
// promises: the readable report, the XML and the HTML report write the
// character sent as \x1b or \u{9b} and the typed one as \\x1b or \\u{9b},
// never the doubled form of a name escaped twice; the JSON lines read back
// to the name as the device sent it; and nothing a terminal could act on
// is written raw.
//
// The multicast DNS name carries an escape character and a C1 control
// character (U+009B). XML forbids the escape character, so the UPnP name
// carries the C1 control character alone.
func TestADeviceNameReadsBackInEveryFormat(t *testing.T) {
	const (
		mdnsLabel = "dev\x1b[5m\u009bice\\x1b[5m\\u{9b}"
		mdnsName  = mdnsLabel + ".local"
		upnpName  = "Spe\u009baker\\x1b\\u{9b}"
	)
	answer := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),
		[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, byte(1 + len(mdnsLabel) + len("\x05local\x00"))},
		[]byte(string(rune(len(mdnsLabel)))+mdnsLabel+"\x05local\x00"),
	)
	device := respond(t, func(request []byte) [][]byte { return [][]byte{withID(answer, request)} })
	found, _, _ := mdnsResolver(device).Lookup(context.Background(), loopback)
	description := readDescription([]byte(`<root><device><friendlyName>Spe&#x9b;aker\x1b\u{9b}</friendlyName></device></root>`))
	if len(found) != 1 || found[0].Name != mdnsName || len(description.names) != 1 || description.names[0] != upnpName {
		t.Fatalf("read %q and %q; want %q and %q, as the device sent them", found, description.names, mdnsName, upnpName)
	}

	device9 := &output.Neighbour{
		HardwareAddress: "00:00:5e:00:53:09", AddressKind: output.AddressUniversal, Interface: "en0",
		Methods: []string{output.MethodDatagram},
		Names:   []output.DeviceName{found[0], {Name: description.names[0], Source: output.NameUPnP}},
	}
	report := output.Report{
		Version: "0.1.0-dev", Args: []string{"raadmap", "--local-network"},
		Stats: output.Stats{Hosts: 1, HostDetails: []output.Host{{IP: "192.0.2.9", Up: true, Neighbour: device9}}},
	}
	for _, format := range output.Formats() {
		var b bytes.Buffer
		if err := output.WriteReport(&b, format, report); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		written := b.String()
		if strings.ContainsAny(written, "\x1b\u009b") {
			t.Errorf("the %s report holds a control character raw", format)
		}
		switch format {
		case output.FormatJSONLines:
			earlier, err := output.ReadJSONLines(&b)
			if err != nil || len(earlier.Hosts) != 1 || earlier.Hosts[0].Neighbour == nil {
				t.Fatalf("the JSON lines do not read back (%v):\n%s", err, written)
			}
			names := earlier.Hosts[0].Neighbour.Names
			if len(names) != 2 || names[0].Name != mdnsName || names[1].Name != upnpName {
				t.Errorf("the JSON lines read the names back as %q, want %q and %q", names, mdnsName, upnpName)
			}
		case output.FormatGrep:
			// The line form carries no device names (docs/OUTPUT.md section 9).
		default:
			for _, name := range []string{mdnsName, upnpName} {
				shown := output.Sanitise(name)
				if !strings.Contains(written, shown) {
					t.Errorf("the %s report does not show %q as %s", format, name, shown)
				}
				if twice := output.Sanitise(shown); strings.Contains(written, twice) {
					t.Errorf("the %s report shows %q escaped twice, %s", format, name, twice)
				}
			}
		}
	}
}
