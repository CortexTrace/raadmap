package names

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/probe"
)

// routerDescription is a device description written by hand in the layout
// of the UPnP Device Architecture. The device and its maker are made up.
const routerDescription = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Hallway Router</friendlyName>
    <manufacturer>Example Networks</manufacturer>
    <manufacturerURL>http://203.0.113.80/</manufacturerURL>
    <modelName>Gateway</modelName>
    <modelNumber>GW-200</modelNumber>
    <UDN>uuid:00000000-0000-0000-0000-000000000001</UDN>
    <deviceList>
      <device>
        <friendlyName>Inner Device</friendlyName>
        <manufacturer>Inner Maker</manufacturer>
        <modelName>Inner Model</modelName>
      </device>
    </deviceList>
    <presentationURL>http://203.0.113.80/</presentationURL>
  </device>
</root>`

// upnpDevice is a stand-in UPnP device on loopback: a web server for the
// description and a UDP listener that answers a search with a LOCATION.
type upnpDevice struct {
	// web serves the description.
	web *httptest.Server
	// search answers the search.
	search *standIn
	// fetches counts the HTTP requests the web server received.
	fetches atomic.Int32
	// lastRequest is the most recent HTTP request.
	lastRequest atomic.Pointer[http.Request]
}

// newUPnPDevice starts a stand-in device whose web server answers with
// handler and whose search answer carries the LOCATION location returns
// from the web server's address ("127.0.0.1:port").
func newUPnPDevice(t *testing.T, handler http.HandlerFunc, location func(webAddress string) string) *upnpDevice {
	t.Helper()
	d := &upnpDevice{}
	d.web = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.fetches.Add(1)
		d.lastRequest.Store(r)
		handler(w, r)
	}))
	t.Cleanup(d.web.Close)
	webAddress := strings.TrimPrefix(d.web.URL, "http://")
	d.search = respondFromAnotherPort(t, func([]byte) [][]byte {
		return [][]byte{[]byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: " + location(webAddress) +
			"\r\nSERVER: Stand-in/1.0 UPnP/1.0 test/1\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n")}
	})
	return d
}

// resolver returns a resolver that asks only UPnP, on the stand-in's port.
func (d *upnpDevice) resolver() *Resolver {
	return &Resolver{Wait: testWait, Without: []string{"reverse-dns", "mdns", "netbios"}, ports: ports{ssdp: d.search.port}}
}

// serveText returns a handler that serves text as XML.
func serveText(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.Write([]byte(text))
	}
}

// onItself is the LOCATION of a well-behaved device: its own web server.
func onItself(webAddress string) string { return "http://" + webAddress + "/rootDesc.xml" }

func TestUPnPReportsTheFriendlyNameMakerAndModel(t *testing.T) {
	device := newUPnPDevice(t, serveText(routerDescription), onItself)
	names, details, err := device.resolver().Lookup(context.Background(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name != "Hallway Router" || names[0].Source != "upnp" {
		t.Errorf("names %+v; want Hallway Router from upnp", names)
	}
	if details.Maker != "Example Networks" || details.Model != "Gateway GW-200" {
		t.Errorf("maker %q, model %q; want Example Networks, Gateway GW-200", details.Maker, details.Model)
	}
	if got := device.fetches.Load(); got != 1 {
		t.Errorf("%d HTTP requests; want exactly one", got)
	}
	request := device.lastRequest.Load()
	if request.Method != http.MethodGet || request.URL.Path != "/rootDesc.xml" || request.Header.Get("User-Agent") != probe.DefaultUserAgent {
		t.Errorf("the request was %s %s as %q", request.Method, request.URL.Path, request.Header.Get("User-Agent"))
	}
	searches := device.search.received()
	if len(searches) != 1 || !strings.HasPrefix(string(searches[0]), "M-SEARCH * HTTP/1.1\r\n") {
		t.Errorf("the device was sent %d searches: %q", len(searches), searches)
	}
}

func TestUPnPNeverFetchesFromAnAddressTheAnswerPointsAt(t *testing.T) {
	// Each of these answers names somewhere other than the device that
	// answered. The stand-in web server plays the part of that other host:
	// it must never be asked, by name, by another address, or by any
	// trick of spelling.
	elsewhere := map[string]func(webAddress string) string{
		"a name":                  func(a string) string { return "http://localhost:" + portOf(a) + "/rootDesc.xml" },
		"another address":         func(a string) string { return "http://127.0.0.2:" + portOf(a) + "/rootDesc.xml" },
		"an internet address":     func(a string) string { return "http://203.0.113.9/rootDesc.xml" },
		"the device as user name": func(a string) string { return "http://127.0.0.1@localhost:" + portOf(a) + "/rootDesc.xml" },
		"HTTPS":                   func(a string) string { return "https://" + a + "/rootDesc.xml" },
		"IPv6 loopback":           func(a string) string { return "http://[::1]:" + portOf(a) + "/rootDesc.xml" },
		"nothing usable":          func(a string) string { return "rootDesc.xml" },
	}
	for name, location := range elsewhere {
		device := newUPnPDevice(t, serveText(routerDescription), location)
		resolver := device.resolver()
		resolver.Wait = shortWait
		names, details, err := resolver.Lookup(context.Background(), loopback)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != 0 || details.Maker != "" {
			t.Errorf("%s: the answer was believed: %+v %+v", name, names, details)
		}
		if got := device.fetches.Load(); got != 0 {
			t.Errorf("%s: %d HTTP requests were made; want none", name, got)
		}
	}
}

// portOf returns the port of an "address:port".
func portOf(address string) string {
	return address[strings.LastIndex(address, ":")+1:]
}

func TestUPnPDoesNotFollowARedirect(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		w.Write([]byte(routerDescription))
	}))
	defer other.Close()
	device := newUPnPDevice(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/rootDesc.xml", http.StatusFound)
	}, onItself)
	names, _, _ := device.resolver().Lookup(context.Background(), loopback)
	if len(names) != 0 {
		t.Errorf("a redirected description was believed: %+v", names)
	}
	if device.fetches.Load() != 1 || followed.Load() != 0 {
		t.Errorf("%d requests to the device and %d to where it redirected; want 1 and 0", device.fetches.Load(), followed.Load())
	}
}

func TestUPnPRefusesADescriptionThatIsTooLarge(t *testing.T) {
	padding := strings.Repeat(" ", maxDescriptionBytes)
	device := newUPnPDevice(t, serveText(routerDescription+padding), onItself)
	names, details, _ := device.resolver().Lookup(context.Background(), loopback)
	if len(names) != 0 || details.Maker != "" {
		t.Errorf("a description past the size bound was read: %+v %+v", names, details)
	}
	fits := strings.Repeat(" ", maxDescriptionBytes-len(routerDescription))
	device = newUPnPDevice(t, serveText(routerDescription+fits), onItself)
	if names, _, _ := device.resolver().Lookup(context.Background(), loopback); len(names) != 1 {
		t.Errorf("a description exactly at the size bound was refused")
	}
}

func TestUPnPGivesUpOnADeviceThatNeverFinishes(t *testing.T) {
	release := make(chan struct{})
	device := newUPnPDevice(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.Write([]byte(routerDescription[:60]))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, onItself)
	defer close(release)
	resolver := device.resolver()
	resolver.descriptionTimeout = 200 * time.Millisecond
	started := time.Now()
	names, _, err := resolver.Lookup(context.Background(), loopback)
	if err != nil || len(names) != 0 {
		t.Errorf("names %+v, error %v; want nothing from half a description", names, err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("the lookup took %s; the description is bounded in time", elapsed)
	}
}

func TestUPnPIgnoresAnAnswerThatIsNotADescription(t *testing.T) {
	answers := map[string]http.HandlerFunc{
		"not found":      func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"a sign-in page": serveText("<html><body><form>password</form></body></html>"),
		"not XML":        serveText("\x00\x01\x02 binary"),
		"empty":          serveText(""),
	}
	for name, handler := range answers {
		device := newUPnPDevice(t, handler, onItself)
		names, details, err := device.resolver().Lookup(context.Background(), loopback)
		if err != nil || len(names) != 0 || details.Maker != "" || details.Model != "" {
			t.Errorf("%s: names %+v, details %+v, error %v; want nothing", name, names, details, err)
		}
	}
}

func TestReadDescriptionTreatsEveryValueAsUntrusted(t *testing.T) {
	long := strings.Repeat("M", 10*maxTextRunes)
	// Every character here is one XML allows, so the document parses and
	// the output formats are what stand between the device and the
	// terminal: U+009B starts a terminal control sequence, U+202E reverses
	// the text after it, and the line break would start a line of the
	// report. The name keeps the first two as the device sent them, for
	// the formats to escape, and folds the line break into a space.
	hostile := `<?xml version="1.0"?>
<!DOCTYPE root [<!ENTITY secret SYSTEM "file:///etc/passwd"><!ENTITY big "` + strings.Repeat("A", 1000) + `">]>
<root>
  <device>
    <friendlyName>Nice&#x9b;31m Name
second line&#x202e;&secret;</friendlyName>
    <manufacturer>` + long + `</manufacturer>
    <modelName>&big;</modelName>
  </device>
</root>`
	found := readDescription([]byte(hostile))
	if len(found.names) != 1 {
		t.Fatalf("names %q; want one", found.names)
	}
	if got, want := found.names[0], "Nice\u009b31m Name second line\u202e&secret;"; got != want {
		t.Errorf("friendly name %q; want %q", got, want)
	}
	if got := len([]rune(found.details.Maker)); got != maxTextRunes {
		t.Errorf("a long maker was kept at %d characters; want %d", got, maxTextRunes)
	}
	if found.details.Model != "&big;" {
		t.Errorf("an entity the document declared was expanded: %q", found.details.Model)
	}
}

func TestReadDescriptionRefusesCharactersXMLForbids(t *testing.T) {
	// A raw escape character is not allowed in XML at all. The reader
	// refuses the whole description, which is the safe answer.
	raw := "<root><device><friendlyName>Nice\x1b[2J Name</friendlyName><manufacturer>Maker</manufacturer></device></root>"
	if found := readDescription([]byte(raw)); len(found.names) != 0 || found.details.Maker != "" {
		t.Errorf("a description with a raw escape character was read: %+v", found)
	}
}

func TestReadDescriptionReadsOnlyTheRootDevice(t *testing.T) {
	found := readDescription([]byte(routerDescription))
	if len(found.names) != 1 || found.names[0] != "Hallway Router" || found.details.Maker != "Example Networks" {
		t.Errorf("read %+v; a nested device's statements must not replace the root device's", found)
	}
	nestedOnly := `<root><device><deviceList><device><friendlyName>Inner</friendlyName></device></deviceList></device></root>`
	if found := readDescription([]byte(nestedOnly)); len(found.names) != 0 {
		t.Errorf("a nested device's name was reported: %+v", found)
	}
}

func TestReadDescriptionReadsASingleByteCharacterSet(t *testing.T) {
	// "Café" with its last letter as the single byte 0xE9.
	latin := "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root><device><friendlyName>Caf\xe9 Speaker</friendlyName></device></root>"
	if found := readDescription([]byte(latin)); len(found.names) != 1 || found.names[0] != "Café Speaker" {
		t.Errorf("read %+v; want Café Speaker", found)
	}
	unknown := "<?xml version=\"1.0\" encoding=\"EBCDIC-US\"?><root><device><friendlyName>X</friendlyName></device></root>"
	if found := readDescription([]byte(unknown)); len(found.names) != 0 {
		t.Errorf("a description in an unknown character set was read: %+v", found)
	}
}

func TestModelText(t *testing.T) {
	tests := []struct{ name, number, want string }{
		{"Gateway", "GW-200", "Gateway GW-200"},
		{"Gateway GW-200", "gw-200", "Gateway GW-200"},
		{"Gateway", "", "Gateway"},
		{"", "GW-200", "GW-200"},
		{"", "", ""},
	}
	for _, test := range tests {
		if got := modelText(test.name, test.number); got != test.want {
			t.Errorf("modelText(%q, %q) = %q; want %q", test.name, test.number, got, test.want)
		}
	}
}

func TestTheDescriptionClientUsesNoProxyAndOneAddress(t *testing.T) {
	var reached atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, r.Host)
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	client := descriptionClient(address)
	if transport := client.Transport.(*http.Transport); transport.Proxy != nil {
		t.Error("the description client would use a proxy")
	}
	// Even a request that names another host is carried to the one
	// address the client was made for.
	response, err := client.Get("http://203.0.113.9:8080/elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if reached.Load() != 1 {
		t.Errorf("the request did not go to the client's one address")
	}
}

func FuzzReadDescription(f *testing.F) {
	f.Add([]byte(routerDescription))
	f.Add([]byte("<root><device><friendlyName>&x;</friendlyName></device></root>"))
	f.Add([]byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root><device><modelName>\xe9</modelName>"))
	f.Fuzz(func(t *testing.T, body []byte) {
		found := readDescription(body)
		for _, text := range append(found.names, found.details.Maker, found.details.Model) {
			if len([]rune(text)) > maxTextRunes {
				t.Fatalf("a value of %d characters was kept", len([]rune(text)))
			}
			for _, r := range text {
				if r < ' ' || r == 0x7f {
					t.Fatalf("a control character was kept in %q", text)
				}
			}
		}
	})
}
