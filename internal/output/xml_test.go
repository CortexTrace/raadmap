package output

import (
	"bytes"
	"encoding/xml"
	"io"
	"reflect"
	"strings"
	"testing"
)

// The reader types below are what a tool that already reads this XML layout
// declares: the names of the common layout and nothing of RaadMap's own. If
// the document decodes into them with the right values, such a tool reads it.

type readerRun struct {
	XMLName  xml.Name `xml:"nmaprun"`
	Scanner  string   `xml:"scanner,attr"`
	Args     string   `xml:"args,attr"`
	Start    int64    `xml:"start,attr"`
	Version  string   `xml:"version,attr"`
	ScanInfo struct {
		Type        string `xml:"type,attr"`
		Protocol    string `xml:"protocol,attr"`
		NumServices int    `xml:"numservices,attr"`
		Services    string `xml:"services,attr"`
	} `xml:"scaninfo"`
	Hosts    []readerHost `xml:"host"`
	RunStats struct {
		Finished struct {
			Time    int64  `xml:"time,attr"`
			Elapsed string `xml:"elapsed,attr"`
			Exit    string `xml:"exit,attr"`
		} `xml:"finished"`
		Hosts struct {
			Up    int `xml:"up,attr"`
			Down  int `xml:"down,attr"`
			Total int `xml:"total,attr"`
		} `xml:"hosts"`
	} `xml:"runstats"`
}

type readerHost struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	Address struct {
		Addr     string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
	} `xml:"address"`
	HostNames []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	ExtraPorts []struct {
		State   string `xml:"state,attr"`
		Count   int    `xml:"count,attr"`
		Reasons struct {
			Reason string `xml:"reason,attr"`
			Ports  string `xml:"ports,attr"`
		} `xml:"extrareasons"`
	} `xml:"ports>extraports"`
	Ports []readerPort `xml:"ports>port"`
	Times struct {
		SRTT int `xml:"srtt,attr"`
	} `xml:"times"`
}

type readerPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"state"`
	Service struct {
		Name      string   `xml:"name,attr"`
		Product   string   `xml:"product,attr"`
		Version   string   `xml:"version,attr"`
		ExtraInfo string   `xml:"extrainfo,attr"`
		OSType    string   `xml:"ostype,attr"`
		Tunnel    string   `xml:"tunnel,attr"`
		Method    string   `xml:"method,attr"`
		Conf      int      `xml:"conf,attr"`
		CPE       []string `xml:"cpe"`
	} `xml:"service"`
}

// readXML renders the full report as XML and decodes it as a reader would.
func readXML(t *testing.T) readerRun {
	t.Helper()
	var run readerRun
	if err := xml.Unmarshal(render(t, FormatXML, fullReport()), &run); err != nil {
		t.Fatalf("the XML report does not decode: %v", err)
	}
	return run
}

func TestXMLReadsBackAsTheCommonLayout(t *testing.T) {
	run := readXML(t)
	if run.Scanner != xmlScannerName || run.Version != "0.1.0-dev" || run.Start != fixtureStarted.Unix() {
		t.Errorf("root: scanner %q, version %q, start %d", run.Scanner, run.Version, run.Start)
	}
	if want := "raadmap -ports top1000 -user-agent 'lab scan' localhost ::1 127.0.0.2"; run.Args != want {
		t.Errorf("args = %q, want %q", run.Args, want)
	}
	if info := run.ScanInfo; info.Type != "connect" || info.Protocol != "tcp" || info.NumServices != 1000 ||
		info.Services != "1-996,3000,5000,6379,8443" {
		t.Errorf("scaninfo = %+v", info)
	}
	stats := run.RunStats
	if stats.Hosts.Up != 2 || stats.Hosts.Down != 1 || stats.Hosts.Total != 3 ||
		stats.Finished.Elapsed != "12.34" || stats.Finished.Exit != "success" || stats.Finished.Time != fixtureFinished.Unix() {
		t.Errorf("runstats = %+v", stats)
	}
	if len(run.Hosts) != 3 {
		t.Fatalf("%d hosts, want 3", len(run.Hosts))
	}
}

func TestXMLHostsReadBack(t *testing.T) {
	hosts := readXML(t).Hosts
	first := hosts[0]
	if first.Status.State != "up" || first.Address.Addr != "127.0.0.1" || first.Address.AddrType != "ipv4" || first.Times.SRTT != 420 {
		t.Errorf("first host: %+v %+v srtt %d", first.Status, first.Address, first.Times.SRTT)
	}
	names := map[string]string{}
	for _, n := range first.HostNames {
		names[n.Type] += n.Name + " "
	}
	if names["user"] != "localhost " || names["PTR"] != "localhost loopback.test " {
		t.Errorf("host names = %v", names)
	}
	if len(first.ExtraPorts) != 1 || first.ExtraPorts[0].State != "closed" || first.ExtraPorts[0].Count != 990 ||
		first.ExtraPorts[0].Reasons.Reason != "conn-refused" ||
		first.ExtraPorts[0].Reasons.Ports != "1-21,24,26-79,81-110,112-442,444-501,503-996,6379" {
		t.Errorf("ports not listed = %+v", first.ExtraPorts)
	}
	if v6 := hosts[1]; v6.Address.Addr != "::1" || v6.Address.AddrType != "ipv6" || len(v6.Ports) != 1 {
		t.Errorf("IPv6 host: %+v with %d ports", v6.Address, len(v6.Ports))
	}
	down := hosts[2]
	if down.Status.State != "down" || down.Status.Reason != "no-response" || len(down.Ports) != 0 ||
		len(down.ExtraPorts) != 1 || down.ExtraPorts[0].State != "filtered" || down.ExtraPorts[0].Count != 1000 {
		t.Errorf("host that did not answer: %+v, not listed %+v", down.Status, down.ExtraPorts)
	}
}

func TestXMLPortsReadBack(t *testing.T) {
	ports := map[int]readerPort{}
	for _, p := range readXML(t).Hosts[0].Ports {
		ports[p.PortID] = p
	}
	if len(ports) != 10 {
		t.Fatalf("%d ports listed, want 10", len(ports))
	}
	ssh := ports[22]
	if ssh.State.State != "open" || ssh.State.Reason != "syn-ack" || ssh.Protocol != "tcp" ||
		ssh.Service.Name != "ssh" || ssh.Service.Product != "OpenSSH" || ssh.Service.Version != "9.6p1" ||
		ssh.Service.ExtraInfo != "Debian 4; protocol 2.0" || ssh.Service.OSType != "Linux" ||
		ssh.Service.Method != "probed" || ssh.Service.Conf != 10 ||
		!reflect.DeepEqual(ssh.Service.CPE, []string{"cpe:/a:openbsd:openssh:9.6:p1", "cpe:/o:linux:linux_kernel"}) {
		t.Errorf("port 22 = %+v", ssh)
	}
	if web := ports[443]; web.Service.Name != "http" || web.Service.Tunnel != "ssl" || web.Service.Product != "Grafana" {
		t.Errorf("port 443 = %+v", web.Service)
	}
	if only := ports[8443]; only.Service.Name != "tls" || only.Service.Tunnel != "" {
		t.Errorf("a port with TLS alone should be named tls with no tunnel: %+v", only.Service)
	}
	if guess := ports[5000]; guess.Service.Name != "upnp" || guess.Service.Method != "table" || guess.Service.Conf != 3 {
		t.Errorf("a guess from the port number should be marked as one: %+v", guess.Service)
	}
	if unknown := ports[111]; unknown.Service.Name != "" || unknown.State.State != "filtered" || unknown.State.Reason != ReasonUnreachable {
		t.Errorf("port 111 = %+v", unknown)
	}
	if closed, quiet := ports[23], ports[25]; closed.State.Reason != "conn-refused" || quiet.State.Reason != "no-response" {
		t.Errorf("reasons: closed %q, no answer %q", closed.State.Reason, quiet.State.Reason)
	}
}

// commonLayoutNames are the element names of the common layout RaadMap
// writes; any other element must be one of its own, in its namespace.
var commonLayoutNames = map[string]bool{
	"nmaprun": true, "scaninfo": true, "verbose": true, "debugging": true, "host": true, "status": true,
	"address": true, "hostnames": true, "hostname": true, "ports": true, "extraports": true, "extrareasons": true,
	"port": true, "state": true, "service": true, "cpe": true, "times": true, "runstats": true, "finished": true,
	"hosts": true,
}

// TestXMLKeepsItsOwnDetailApart checks what lets a reader of the common
// layout skip RaadMap's detail: every element is either a name of that
// layout or one in RaadMap's namespace; none of RaadMap's elements shares a
// name with the layout or carries text; and only the layout's cpe element
// carries text at all.
func TestXMLKeepsItsOwnDetailApart(t *testing.T) {
	dec := xml.NewDecoder(bytes.NewReader(render(t, FormatXML, fullReport())))
	var path []xml.Name
	own := 0
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch tok := token.(type) {
		case xml.StartElement:
			path = append(path, tok.Name)
			switch {
			case tok.Name.Space == XMLNamespace:
				own++
				if commonLayoutNames[tok.Name.Local] {
					t.Errorf("RaadMap's element %q shares a name with the common layout", tok.Name.Local)
				}
			case tok.Name.Space != "" || !commonLayoutNames[tok.Name.Local]:
				t.Errorf("unexpected element %q in namespace %q", tok.Name.Local, tok.Name.Space)
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		case xml.CharData:
			if strings.TrimSpace(string(tok)) != "" && path[len(path)-1].Local != "cpe" {
				t.Errorf("element %q carries text %q", path[len(path)-1].Local, tok)
			}
		}
	}
	if own == 0 {
		t.Error("the document carries none of RaadMap's own detail")
	}
}

// TestXMLTypesHoldNoPlainString enforces the rule that makes the XML safe by
// construction: every string in the encoded types is a safeText, or a
// quotedText where it holds an answer the scanner quoted.
func TestXMLTypesHoldNoPlainString(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type, string)
	walk = func(typ reflect.Type, where string) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice:
			walk(typ.Elem(), where)
		case reflect.String:
			if typ != reflect.TypeFor[safeText]() && typ != reflect.TypeFor[quotedText]() {
				t.Errorf("%s is a plain string; make it a safeText", where)
			}
		case reflect.Struct:
			if seen[typ] || typ == reflect.TypeFor[xml.Name]() {
				return
			}
			seen[typ] = true
			for i := range typ.NumField() {
				walk(typ.Field(i).Type, typ.Name()+"."+typ.Field(i).Name)
			}
		}
	}
	walk(reflect.TypeFor[xmlRun](), "xmlRun")
}

func TestXMLCommentNeverHoldsTwoHyphens(t *testing.T) {
	out := string(render(t, FormatXML, Report{Version: "1.0--rc--1 -->"}))
	comment := out[strings.Index(out, "<!--")+len("<!--") : strings.Index(out, "-->")]
	if strings.Contains(comment, "--") {
		t.Errorf("comment holds two hyphens in a row: %q", comment)
	}
	if err := xml.Unmarshal([]byte(out), new(readerRun)); err != nil {
		t.Errorf("document does not parse: %v", err)
	}
}

func TestXMLWithoutPortListLeavesRangesOut(t *testing.T) {
	r := fullReport()
	r.ScannedPorts = nil
	var run readerRun
	if err := xml.Unmarshal(render(t, FormatXML, r), &run); err != nil {
		t.Fatal(err)
	}
	if run.ScanInfo.Services != "" || run.ScanInfo.NumServices != 1000 || run.Hosts[0].ExtraPorts[0].Reasons.Ports != "" {
		t.Errorf("without the port list: services %q, numservices %d, ports %q",
			run.ScanInfo.Services, run.ScanInfo.NumServices, run.Hosts[0].ExtraPorts[0].Reasons.Ports)
	}
}

func TestAddressType(t *testing.T) {
	for ip, want := range map[string]safeText{"127.0.0.1": "ipv4", "::1": "ipv6", "fe80::1%lo0": "ipv6", "not an address": "ipv4"} {
		if got := addressType(ip); got != want {
			t.Errorf("addressType(%q) = %q, want %q", ip, got, want)
		}
	}
}
