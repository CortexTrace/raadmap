package fingerprint

import (
	"strings"
	"testing"
	"testing/fstest"
)

// fieldsFile names an SSH server from its software field, a mail server
// from its banner with a detail read from the same field, and a SIP server
// from its Server header; and holds one converted entry that matches the
// same banner as an own one.
const fieldsFile = `family: demo
fingerprints:
  - id: demo-ssh
    service: ssh
    probe: greeting
    part: ssh-software
    match: '^DemoSSH_([0-9.]+)$'
    product: DemoSSH
    version: $1
    source: {kind: rfc, rfc: 4253}
  - id: demo-mail
    service: smtp
    probe: greeting
    part: banner
    match: '^(\S+) DemoMail ready$'
    product: DemoMail
    details:
      - match: '^(\S+) '
        text: host $1
        on_part: true
    source: {kind: rfc, rfc: 5321}
  - id: demo-mail-converted
    service: smtp
    probe: greeting
    part: banner
    match: 'DemoMail'
    product: Other Mail
    source: {kind: third-party, entry: Demo collection}
  - id: demo-sip
    service: sip
    probe: sip-options
    part: header:Server
    match: '^DemoPBX/([0-9.]+)$'
    product: DemoPBX
    version: $1
    source: {kind: rfc, rfc: 3261}
`

func TestFieldParts(t *testing.T) {
	d, err := Load(fstest.MapFS{"demo.yaml": {Data: []byte(fieldsFile)}}, append(probes, "sip-options"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		probe, answer, id, version, info string
	}{
		{"greeting", "SSH-2.0-DemoSSH_2.1\r\n", "demo-ssh", "2.1", ""},
		{"greeting", "220 mx.example DemoMail ready\r\n", "demo-mail", "", "host mx.example"},
		{"sip-options", "SIP/2.0 200 OK\r\nServer: DemoPBX/16.1\r\n\r\n", "demo-sip", "16.1", ""},
	}
	for _, c := range cases {
		r, ok := d.Match(c.probe, []byte(c.answer))
		if !ok || r.ID != c.id || r.Version != c.version || r.Info != c.info {
			t.Errorf("%q: got %+v, %v; want %s %q %q", c.answer, r, ok, c.id, c.version, c.info)
		}
	}
	all := d.MatchAll("greeting", []byte("220 mx.example DemoMail ready\r\n"))
	if len(all) != 2 || all[0].ID != "demo-mail" || all[0].Converted || !all[1].Converted {
		t.Errorf("the own entry must come first and the converted one be marked: %+v", all)
	}
}

func TestFieldPartNeedsItsProbe(t *testing.T) {
	bad := strings.Replace(fieldsFile, "probe: greeting\n    part: ssh-software", "probe: http-get\n    part: ssh-software", 1)
	_, err := Load(fstest.MapFS{"demo.yaml": {Data: []byte(bad)}}, append(probes, "sip-options"))
	if err == nil || !strings.Contains(err.Error(), `part "ssh-software" is read only from the answers to greeting`) {
		t.Errorf("a field part on the wrong probe must be refused, got %v", err)
	}
	onPart := strings.Replace(fieldsFile, "    part: banner\n    match: '^(\\S+) DemoMail ready$'", "    match: '^220 (\\S+) DemoMail ready'", 1)
	_, err = Load(fstest.MapFS{"demo.yaml": {Data: []byte(onPart)}}, append(probes, "sip-options"))
	if err == nil || !strings.Contains(err.Error(), "on_part needs an entry with a part") {
		t.Errorf("on_part without a part must be refused, got %v", err)
	}
}
