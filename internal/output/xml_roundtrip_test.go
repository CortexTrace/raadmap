package output

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// The types below read both the common layout and RaadMap's own elements,
// so the test can rebuild every Record and Host from the XML report and show
// that the document loses nothing the JSON lines carry.

type fullRun struct {
	Hosts []fullHost `xml:"host"`
	// Caveats are the caveats of the run, which close the document.
	Caveats []fullCaveat `xml:"runstats>caveat"`
}

// fullCaveat reads the element that carries a Caveat.
type fullCaveat struct {
	Kind       string `xml:"kind,attr"`
	UnreadRows int    `xml:"unread_rows,attr"`
	Reason     string `xml:"reason,attr"`
	Text       string `xml:"text,attr"`
}

type fullHost struct {
	Address struct {
		Addr string `xml:"addr,attr"`
	} `xml:"address"`
	HostNames []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports  []fullPort `xml:"ports>port"`
	Detail struct {
		Up           bool           `xml:"up,attr"`
		LatencyMS    float64        `xml:"latency_ms,attr"`
		Open         int            `xml:"open,attr"`
		Closed       int            `xml:"closed,attr"`
		Filtered     int            `xml:"filtered,attr"`
		Unfinished   bool           `xml:"unfinished,attr"`
		Wait         *xmlAnswerWait `xml:"answer_wait"`
		ReverseNames []nameTag      `xml:"reverse_name"`
		OS           []nameTag      `xml:"stated_os"`
		OSCPE        []nameTag      `xml:"os_cpe"`
		Neighbour    *fullNeighbour `xml:"neighbour"`
		Honeypot     *struct {
			Confidence string    `xml:"confidence,attr"`
			Score      float64   `xml:"score,attr"`
			Programs   []nameTag `xml:"program"`
			Reasons    []nameTag `xml:"reason"`
		} `xml:"honeypot"`
	} `xml:"hostdetail"`
}

// fullNeighbour reads the element that carries a Neighbour.
type fullNeighbour struct {
	HardwareAddress string    `xml:"hardware_address,attr"`
	AddressKind     string    `xml:"address_kind,attr"`
	Vendor          string    `xml:"vendor,attr"`
	Interface       string    `xml:"interface,attr"`
	Maker           string    `xml:"maker,attr"`
	Model           string    `xml:"model,attr"`
	Workgroup       string    `xml:"workgroup,attr"`
	Methods         []nameTag `xml:"found_by"`
	Names           []struct {
		Name   string `xml:"name,attr"`
		Source string `xml:"source,attr"`
	} `xml:"device_name"`
	Services []nameTag `xml:"announced_service"`
}

// neighbour rebuilds a Neighbour, or nil when the address has none.
func (n *fullNeighbour) neighbour() *Neighbour {
	if n == nil {
		return nil
	}
	out := &Neighbour{HardwareAddress: n.HardwareAddress, AddressKind: n.AddressKind, Vendor: n.Vendor,
		Interface: n.Interface, Methods: names(n.Methods), Maker: n.Maker, Model: n.Model,
		Services: names(n.Services), Workgroup: n.Workgroup}
	for _, name := range n.Names {
		out.Names = append(out.Names, DeviceName{Name: name.Name, Source: name.Source})
	}
	return out
}

// nameTag is a list item carried in a name attribute.
type nameTag struct {
	Name string `xml:"name,attr"`
}

// names returns the items of a list, or nil for none, as the Record holds it.
func names(tags []nameTag) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, len(tags))
	for i, tag := range tags {
		out[i] = tag.Name
	}
	return out
}

type fullPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		OSType  string `xml:"ostype,attr"`
	} `xml:"service"`
	Detail fullDetail `xml:"portdetail"`
}

type fullDetail struct {
	Service           string `xml:"service,attr"`
	ServiceGuess      string `xml:"service_guess,attr"`
	Info              string `xml:"info,attr"`
	Reason            string `xml:"reason,attr"`
	FingerprintID     string `xml:"fingerprint_id,attr"`
	StoppedOnBudget   bool   `xml:"stopped_on_budget,attr"`
	KeptToOwnProtocol bool   `xml:"kept_to_own_protocol,attr"`
	Via               *struct {
		Product       string `xml:"product,attr"`
		Version       string `xml:"version,attr"`
		FingerprintID string `xml:"fingerprint_id,attr"`
	} `xml:"via"`
	SSH *struct {
		Protocol        string    `xml:"protocol,attr"`
		Software        string    `xml:"software,attr"`
		Comment         string    `xml:"comment,attr"`
		Distribution    string    `xml:"distribution,attr"`
		PackageRevision string    `xml:"package_revision,attr"`
		KeyExchange     []nameTag `xml:"key_exchange"`
		HostKeys        []nameTag `xml:"host_key"`
		Ciphers         []nameTag `xml:"cipher"`
		MACs            []nameTag `xml:"mac"`
		Compression     []nameTag `xml:"compression"`
	} `xml:"ssh"`
	HTTP *struct {
		Status      int       `xml:"status,attr"`
		Title       string    `xml:"title,attr"`
		Server      string    `xml:"server,attr"`
		PoweredBy   string    `xml:"powered_by,attr"`
		ContentType string    `xml:"content_type,attr"`
		Generator   string    `xml:"generator,attr"`
		Location    string    `xml:"location,attr"`
		Methods     []nameTag `xml:"method"`
		Headers     []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:"value,attr"`
		} `xml:"header"`
	} `xml:"http"`
	TLS *struct {
		Version     string `xml:"version,attr"`
		CipherSuite string `xml:"cipher_suite,attr"`
		KeyExchange string `xml:"key_exchange,attr"`
		ALPN        string `xml:"alpn,attr"`
		JARM        string `xml:"jarm,attr"`
		Certificate *struct {
			Subject    string    `xml:"subject,attr"`
			Issuer     string    `xml:"issuer,attr"`
			KeyType    string    `xml:"key_type,attr"`
			KeyBits    int       `xml:"key_bits,attr"`
			NotBefore  time.Time `xml:"not_before,attr"`
			NotAfter   time.Time `xml:"not_after,attr"`
			Expired    bool      `xml:"expired,attr"`
			SelfSigned bool      `xml:"self_signed,attr"`
			DNSNames   []nameTag `xml:"dns_name"`
		} `xml:"certificate"`
	} `xml:"tls"`
	CPE                    []nameTag `xml:"cpe23"`
	VulnerabilitiesMatched int       `xml:"vulnerabilities_matched,attr"`
	VulnerabilitiesScoped  int       `xml:"vulnerabilities_scoped,attr"`
	Conditional            int       `xml:"conditional,attr"`
	Vulnerabilities        []struct {
		ID             string  `xml:"id,attr"`
		Severity       string  `xml:"severity,attr"`
		Score          float64 `xml:"score,attr"`
		KnownExploited bool    `xml:"known_exploited,attr"`
		Likelihood     float64 `xml:"likelihood,attr"`
		Match          string  `xml:"match,attr"`
		Confirmed      bool    `xml:"confirmed,attr"`
		Published      string  `xml:"published,attr"`
		Summary        string  `xml:"summary,attr"`
		Product        string  `xml:"product,attr"`
		Scope          string  `xml:"scope,attr"`
		Condition      string  `xml:"condition,attr"`
	} `xml:"vulnerability"`
	RuledOutTotal          int `xml:"ruled_out_total,attr"`
	RuledOutKnownExploited int `xml:"ruled_out_known_exploited,attr"`
	RuledOut               []struct {
		ID             string  `xml:"id,attr"`
		Severity       string  `xml:"severity,attr"`
		Score          float64 `xml:"score,attr"`
		KnownExploited bool    `xml:"known_exploited,attr"`
		Likelihood     float64 `xml:"likelihood,attr"`
		Published      string  `xml:"published,attr"`
		Summary        string  `xml:"summary,attr"`
		Product        string  `xml:"product,attr"`
		Scope          string  `xml:"scope,attr"`
		Condition      string  `xml:"condition,attr"`
		RuledOutBy     string  `xml:"ruled_out_by,attr"`
	} `xml:"ruled_out"`
	Evidence *fullEvidence  `xml:"evidence"`
	Answers  []fullEvidence `xml:"answer"`
}

type fullEvidence struct {
	Label     string `xml:"label,attr"`
	Probe     string `xml:"probe,attr"`
	OverTLS   bool   `xml:"over_tls,attr"`
	Data      string `xml:"data,attr"`
	Truncated bool   `xml:"truncated,attr"`
}

// evidence rebuilds an Evidence. A conversion, not a field-by-field copy: it compiles
// only while the two types hold the same fields, so a field added to Evidence and
// forgotten in the XML stops this test from building instead of comparing a zero.
func (e fullEvidence) evidence() Evidence {
	return Evidence(e)
}

// record rebuilds the Record of a port on a host.
func (p fullPort) record(hostName, ip string) Record {
	d := p.Detail
	rec := Record{
		Host: hostName, IP: ip, Port: p.PortID, Protocol: p.Protocol, State: p.State.State,
		Service: d.Service, Product: p.Service.Product, Version: p.Service.Version, OS: p.Service.OSType,
		FingerprintID: d.FingerprintID, StoppedOnBudget: d.StoppedOnBudget, KeptToOwnProtocol: d.KeptToOwnProtocol, Reason: d.Reason,
		ServiceGuess: d.ServiceGuess, Info: d.Info, CPE: names(d.CPE),
		VulnerabilitiesMatched: d.VulnerabilitiesMatched, VulnerabilitiesScoped: d.VulnerabilitiesScoped,
		Conditional: d.Conditional, RuledOutTotal: d.RuledOutTotal, RuledOutKnownExploited: d.RuledOutKnownExploited,
	}
	if d.Via != nil {
		rec.Via = &Via{Product: d.Via.Product, Version: d.Via.Version, FingerprintID: d.Via.FingerprintID}
	}
	if s := d.SSH; s != nil {
		rec.SSH = &SSHInfo{Protocol: s.Protocol, Software: s.Software, Comment: s.Comment, Distribution: s.Distribution,
			PackageRevision: s.PackageRevision, KeyExchange: names(s.KeyExchange), HostKeys: names(s.HostKeys),
			Ciphers: names(s.Ciphers), MACs: names(s.MACs), Compression: names(s.Compression)}
	}
	if h := d.HTTP; h != nil {
		rec.HTTP = &HTTPInfo{Status: h.Status, Title: h.Title, Server: h.Server, PoweredBy: h.PoweredBy,
			ContentType: h.ContentType, Generator: h.Generator, Location: h.Location, Methods: names(h.Methods)}
		for _, header := range h.Headers {
			if rec.HTTP.Headers == nil {
				rec.HTTP.Headers = map[string]string{}
			}
			rec.HTTP.Headers[header.Name] = header.Value
		}
	}
	if s := d.TLS; s != nil {
		rec.TLS = &tlsinfo.Info{Version: s.Version, CipherSuite: s.CipherSuite, KeyExchange: s.KeyExchange, ALPN: s.ALPN, JARM: s.JARM}
		if c := s.Certificate; c != nil {
			rec.TLS.Certificate = &tlsinfo.Certificate{Subject: c.Subject, Issuer: c.Issuer, DNSNames: names(c.DNSNames),
				KeyType: c.KeyType, KeyBits: c.KeyBits, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
				Expired: c.Expired, SelfSigned: c.SelfSigned}
		}
	}
	for _, v := range d.Vulnerabilities {
		rec.Vulnerabilities = append(rec.Vulnerabilities, Vulnerability{ID: v.ID, Severity: v.Severity, Score: v.Score,
			KnownExploited: v.KnownExploited, Likelihood: v.Likelihood, Match: v.Match, Confirmed: v.Confirmed,
			Published: v.Published, Summary: v.Summary, Product: v.Product, Scope: v.Scope, Condition: v.Condition})
	}
	for _, r := range d.RuledOut {
		rec.RuledOut = append(rec.RuledOut, RuledOut{ID: r.ID, Severity: r.Severity, Score: r.Score,
			KnownExploited: r.KnownExploited, Likelihood: r.Likelihood, Published: r.Published, Summary: r.Summary,
			Product: r.Product, Scope: r.Scope, Condition: r.Condition, RuledOutBy: r.RuledOutBy})
	}
	if d.Evidence != nil {
		evidence := d.Evidence.evidence()
		rec.Evidence = &evidence
	}
	for _, answer := range d.Answers {
		rec.Answers = append(rec.Answers, answer.evidence())
	}
	return rec
}

// portKey names a record by its address and port.
func portKey(rec Record) string {
	return fmt.Sprintf("%s/%d", rec.IP, rec.Port)
}

// quotedFields are the fields that hold an answer as the scanner quoted it
// (Quote), which the XML document carries as it stands, by "Type.Field".
var quotedFields = map[string]bool{"Evidence.Data": true}

// readBackStrings replaces every string in v, a value rebuilt from the XML
// document, by the value its sanitised text stands for (readBack), as a
// reader of the document does to get a value exactly as it was sent. The
// quoted fields are left as they are.
func readBackStrings(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			readBackStrings(t, v.Elem())
		}
	case reflect.String:
		value, whole := readBack(v.String())
		if !whole {
			t.Errorf("%q in the XML holds a backslash that begins no whole escape", v.String())
		}
		v.SetString(value)
	case reflect.Slice:
		for i := range v.Len() {
			readBackStrings(t, v.Index(i))
		}
	case reflect.Map:
		if v.Len() == 0 {
			return
		}
		rebuilt := reflect.MakeMap(v.Type())
		for _, key := range v.MapKeys() {
			name := reflect.New(v.Type().Key()).Elem()
			name.Set(key)
			readBackStrings(t, name)
			entry := reflect.New(v.Type().Elem()).Elem()
			entry.Set(v.MapIndex(key))
			readBackStrings(t, entry)
			rebuilt.SetMapIndex(name, entry)
		}
		v.Set(rebuilt)
	case reflect.Struct:
		for i := range v.NumField() {
			if !quotedFields[v.Type().Name()+"."+v.Type().Field(i).Name] && v.Field(i).CanSet() {
				readBackStrings(t, v.Field(i))
			}
		}
	}
}

// TestXMLCarriesEverythingTheRecordsHold rebuilds every Record and Host from
// the XML report and compares them with the report it was written from.
// Each value is read back from its sanitised text first, so a value with a
// backslash in it (the fixture has one) must come back with that one
// backslash, and no other value may change.
func TestXMLCarriesEverythingTheRecordsHold(t *testing.T) {
	report := fullReport()
	var run fullRun
	if err := xml.Unmarshal(render(t, FormatXML, report), &run); err != nil {
		t.Fatal(err)
	}
	want := map[string]Record{}
	for _, rec := range report.Records {
		want[portKey(rec)] = rec
	}
	rebuilt := 0
	for i, h := range run.Hosts {
		given := ""
		for _, name := range h.HostNames {
			if name.Type == xmlNameGiven {
				given = name.Name
			}
		}
		host := Host{IP: h.Address.Addr, Name: given, ReverseNames: names(h.Detail.ReverseNames), Up: h.Detail.Up,
			LatencyMS: h.Detail.LatencyMS, Open: h.Detail.Open, Closed: h.Detail.Closed, Filtered: h.Detail.Filtered,
			OS: names(h.Detail.OS), OSCPE: names(h.Detail.OSCPE), Neighbour: h.Detail.Neighbour.neighbour(),
			Unfinished: h.Detail.Unfinished}
		if w := h.Detail.Wait; w != nil {
			host.Wait = &AnswerWait{SmoothedMS: w.SmoothedMS, VarianceMS: w.VarianceMS, TimeoutMS: w.TimeoutMS, Samples: w.Samples}
		}
		if hp := h.Detail.Honeypot; hp != nil {
			host.Honeypot = &Honeypot{Confidence: hp.Confidence, Score: hp.Score, Programs: names(hp.Programs), Reasons: names(hp.Reasons)}
		}
		readBackStrings(t, reflect.ValueOf(&host))
		if !reflect.DeepEqual(host, report.Stats.HostDetails[i]) {
			t.Errorf("host rebuilt from the XML differs:\n got %+v\nwant %+v", host, report.Stats.HostDetails[i])
		}
		recordHost := given
		if recordHost == "" {
			recordHost = h.Address.Addr
		}
		for _, p := range h.Ports {
			got := p.record(recordHost, h.Address.Addr)
			readBackStrings(t, reflect.ValueOf(&got))
			if original := want[portKey(got)]; !reflect.DeepEqual(got, original) {
				t.Errorf("port %d rebuilt from the XML differs:\n got %+v\nwant %+v", got.Port, got, original)
			}
			rebuilt++
		}
	}
	if rebuilt != len(report.Records) {
		t.Errorf("rebuilt %d records of %d", rebuilt, len(report.Records))
	}
}

// TestXMLCarriesTheCaveatsOfTheRun rebuilds every Caveat from the XML report:
// someone who is handed only that document must learn what can have left
// the results incomplete, as a reader of the JSON lines does. A run with no
// caveat has no such element.
func TestXMLCarriesTheCaveatsOfTheRun(t *testing.T) {
	report := fullReport()
	var run fullRun
	if err := xml.Unmarshal(render(t, FormatXML, report), &run); err != nil {
		t.Fatal(err)
	}
	var rebuilt []Caveat
	for _, c := range run.Caveats {
		rebuilt = append(rebuilt, Caveat(c))
	}
	if len(report.Caveats) == 0 || !reflect.DeepEqual(rebuilt, report.Caveats) {
		t.Errorf("caveats rebuilt from the XML differ:\n got %+v\nwant %+v", rebuilt, report.Caveats)
	}

	report.Caveats = nil
	if out := render(t, FormatXML, report); bytes.Contains(out, []byte("raad:caveat")) {
		t.Errorf("a run with no caveat wrote a caveat element:\n%s", out)
	}
}
