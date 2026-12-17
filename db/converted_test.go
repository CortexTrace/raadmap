package db

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/fingerprint/sample"
)

// convertedExamples is the file of example texts tools/convert writes
// beside the converted families.
const convertedExamples = "testdata/converted-examples.yaml"

// example is one text a converted entry must match, with its version.
type example struct {
	Text    string `yaml:"text"`
	Version string `yaml:"version"`
}

// TestConvertedEntriesMatchTheirExamples wraps every example text of every
// converted fingerprint in the answer of the probe the entry is written for
// and requires the whole database's matcher to find that entry in it, with
// the version the example gives. It runs the conversion check of
// tools/convert again against the database as compiled, own entries and
// all.
func TestConvertedEntriesMatchTheirExamples(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(convertedExamples)
	if err != nil {
		t.Fatal(err)
	}
	var examples map[string][]example
	if err := yaml.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range convertedEntries(d) {
		list, ok := examples[e.ID]
		if !ok {
			t.Errorf("%s has no line in %s; run tools/convert again", e.ID, convertedExamples)
			continue
		}
		for _, ex := range list {
			answer, ok := sample.Wrap(e.Probe, e.Part, ex.Text)
			if !ok {
				t.Errorf("%s: example %q cannot be put in an answer", e.ID, ex.Text)
				continue
			}
			if !foundWithVersion(d, e, answer, ex.Version) {
				t.Errorf("%s: not matched in its example %q with version %q", e.ID, ex.Text, ex.Version)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no converted example was checked")
	}
}

// convertedFamilyPrefix starts the name of every family tools/convert
// writes.
const convertedFamilyPrefix = "converted-"

// convertedEntries returns the entries of the families tools/convert wrote.
func convertedEntries(d *fingerprint.DB) []*fingerprint.Entry {
	var out []*fingerprint.Entry
	for fi := range d.Files {
		f := &d.Files[fi]
		if !strings.HasPrefix(f.Family, convertedFamilyPrefix) {
			continue
		}
		for ei := range f.Fingerprints {
			out = append(out, &f.Fingerprints[ei])
		}
	}
	return out
}

// foundWithVersion reports whether the database finds entry e in answer
// and, when want is not empty, reads the version want from it. A honeypot
// signature is looked for among the signatures the answer matches, since
// it never identifies a service.
func foundWithVersion(d *fingerprint.DB, e *fingerprint.Entry, answer []byte, want string) bool {
	if e.Honeypot != "" {
		for _, s := range d.Signatures(e.Probe, answer) {
			if s.ID == e.ID {
				return true
			}
		}
		return false
	}
	for _, r := range d.MatchAll(e.Probe, answer) {
		if r.ID == e.ID {
			return want == "" || r.Version == strings.Join(strings.Fields(want), " ")
		}
	}
	return false
}

// TestOwnEntriesComeBeforeConvertedOnes requires every own entry to be
// tried before every converted one of the same kind (specific or
// generic), so that RaadMap's own observation wins wherever both match.
func TestOwnEntriesComeBeforeConvertedOnes(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	seenConverted := map[bool]bool{}
	for _, e := range d.Entries() {
		converted := e.Source.Kind == fingerprint.KindThirdParty
		if converted {
			seenConverted[e.Generic] = true
			continue
		}
		if seenConverted[e.Generic] {
			t.Fatalf("own entry %s is tried after a converted entry", e.ID)
		}
	}
}

// TestAWordOnAPageNamesNoHoneypot gives the answers of real services whose
// page title, Server header or SNMP description holds a word a honeypot
// program is named for: a shop selling cowrie shells, a garden centre's
// flytrap page, an agent described by its owner. None matches a honeypot
// signature, since that text is written by whoever runs the site; and the
// signature for a greeting that names a honeypot weighs below one strong
// sign, so it never makes a verdict alone.
func TestAWordOnAPageNamesNoHoneypot(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ probe, part, text string }{
		{"http-get", "title", "Cowrie Shell Jewellery"},
		{"http-get", "title", "Dionaea muscipula care guide"},
		{"http-get", "header:Server", "honeypot-labs-web"},
		{"http-get-redirect", "title", "Conpot Garden Supplies"},
		{"udp-snmp-v2c-get", "snmp-sysdescr", "T-Pot reading room printer"},
	} {
		answer, ok := sample.Wrap(c.probe, c.part, c.text)
		if !ok {
			t.Fatalf("%q cannot be put in a %s answer", c.text, c.probe)
		}
		if got := d.Signatures(c.probe, answer); len(got) > 0 {
			t.Errorf("%s %s %q matched honeypot signature %s", c.probe, c.part, c.text, got[0].ID)
		}
	}
	greeting, _ := sample.Wrap("greeting", "", "220 honeypot.example.org ESMTP\r\n")
	for _, s := range d.Signatures("greeting", greeting) {
		if s.Weight >= 0.8 {
			t.Errorf("%s weighs %.2f: a word in a greeting makes a verdict alone", s.ID, s.Weight)
		}
	}
}

// TestASpecificEntryIsNotHiddenByACatchAll gives the answers of a Java
// debug agent that stated its version and of a Remote Desktop server that
// gave its NTLM detail, as the probes receive them, and requires the
// database to name each by the specific entry, not by the entry that only
// recognises the protocol.
func TestASpecificEntryIsNotHiddenByACatchAll(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		probe                     string
		answer                    []byte
		want, wantVersion, wantOS string
	}{
		{"jdwp-handshake", jdwpAnswer("21.0.13.1"), "jdwp-version", "21.0.13.1", ""},
		{"rdp-negotiate", rdpAnswer(), "rdp-ntlm-windows", "", "Windows Server 2022"},
	} {
		got, matched := d.Match(c.probe, c.answer)
		if !matched || got.ID != c.want {
			t.Errorf("%s: matched %q, want %s", c.probe, got.ID, c.want)
			continue
		}
		if got.Version != c.wantVersion || got.OS != c.wantOS {
			t.Errorf("%s: version %q, OS %q; want %q, %q", c.probe, got.Version, got.OS, c.wantVersion, c.wantOS)
		}
	}
}

// lengthPrefixed is a JDWP string: its length in four bytes, then its bytes.
func lengthPrefixed(s string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...)
}

// jdwpAnswer is a debug agent's echo of the handshake followed by its reply
// to VirtualMachine.Version, stating the JVM release given.
func jdwpAnswer(release string) []byte {
	reply := lengthPrefixed("Java Debug Wire Protocol (Reference Implementation) version 21.0")
	reply = binary.BigEndian.AppendUint32(reply, 21)
	reply = binary.BigEndian.AppendUint32(reply, 0)
	reply = append(reply, lengthPrefixed(release)...)
	reply = append(reply, lengthPrefixed("OpenJDK 64-Bit Server VM")...)
	header := binary.BigEndian.AppendUint32(nil, uint32(11+len(reply)))
	header = append(header, 0, 0, 0, 1, 0x80, 0, 0)
	return append(append([]byte("JDWP-Handshake"), header...), reply...)
}

// rdpAnswer is a Remote Desktop server's connection confirm selecting
// network level authentication, followed by the NTLM challenge it sends
// inside it, naming computer DC01 in domain lab.example on build 20348.
func rdpAnswer() []byte {
	var info []byte
	for _, p := range []struct {
		id    uint16
		value string
	}{{2, "LAB"}, {1, "DC01"}, {4, "lab.example"}, {3, "dc01.lab.example"}, {5, "lab.example"}} {
		var v []byte
		for _, u := range utf16.Encode([]rune(p.value)) {
			v = binary.LittleEndian.AppendUint16(v, u)
		}
		info = binary.LittleEndian.AppendUint16(info, p.id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	info = append(info, 0, 0, 0, 0)
	const flagVersion, flagTargetInfo, infoOffset = 0x02000000, 0x00800000, 48 + 8
	msg := []byte("NTLMSSP\x00")
	msg = binary.LittleEndian.AppendUint32(msg, 2)
	msg = append(msg, make([]byte, 8)...)
	msg = binary.LittleEndian.AppendUint32(msg, flagVersion|flagTargetInfo)
	msg = append(msg, make([]byte, 16)...)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint32(msg, infoOffset)
	msg = append(msg, 10, 0, 0x7C, 0x4F, 0, 0, 0, 0x0F)
	msg = append(msg, info...)
	confirm := []byte{0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0, 0, 0x12, 0x34, 0x00, 0x02, 0x1F, 0x08, 0x00, 0x02, 0, 0, 0}
	return append(confirm, append([]byte{0x30, 0x81, byte(len(msg))}, msg...)...)
}
