package names

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/probe"
)

func TestSearchRequestIsWrittenByTheBook(t *testing.T) {
	peer := netip.MustParseAddrPort("192.168.1.20:1900")
	want := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 192.168.1.20:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: upnp:rootdevice\r\n" +
		"USER-AGENT: RaadMap/" + probe.Version + " UPnP/1.1 RaadMap/" + probe.Version + "\r\n" +
		"\r\n"
	if got := string(searchRequest(peer)); got != want {
		t.Errorf("search:\n%q\nwant:\n%q", got, want)
	}
	zoned := netip.AddrPortFrom(netip.MustParseAddr("fe80::1%en0"), 1900)
	if got := string(searchRequest(zoned)); !strings.Contains(got, "HOST: [fe80::1]:1900\r\n") {
		t.Errorf("the HOST header of a search to a link-local address:\n%q", got)
	}
}

func TestSearchAnswerLocation(t *testing.T) {
	accepted := map[string]string{
		"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://192.168.1.20:49152/rootDesc.xml\r\nSERVER: Linux UPnP/1.0 box/1\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n": "http://192.168.1.20:49152/rootDesc.xml",
		"HTTP/1.1 200 OK\nlocation:http://192.168.1.20/d.xml\n\n":                                    "http://192.168.1.20/d.xml",
		"HTTP/1.0 200 OK\r\nExt\r\nLocation :   http://192.168.1.20:80/a b\t\r\n\r\n":                "http://192.168.1.20:80/a b",
		"HTTP/1.1 200 OK\r\nX-Location: http://10.0.0.9/no\r\nLOCATION: http://192.168.1.20/yes\r\n": "http://192.168.1.20/yes",
	}
	for answer, want := range accepted {
		if got, ok := searchAnswerLocation([]byte(answer)); !ok || got != want {
			t.Errorf("answer %q gave %q, %v; want %q", answer, got, ok, want)
		}
	}
	refused := []string{
		"",
		"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.20/d.xml\r\n\r\n",
		"M-SEARCH * HTTP/1.1\r\nLOCATION: http://192.168.1.20/d.xml\r\n\r\n",
		"HTTP/1.1 404 Not Found\r\nLOCATION: http://192.168.1.20/d.xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSERVER: box\r\n\r\n",
		"HTTP/1.1 200 OK\r\nLOCATION:\r\n\r\n",
		"\x00\x01\x02\x03",
	}
	for _, answer := range refused {
		if got, ok := searchAnswerLocation([]byte(answer)); ok {
			t.Errorf("answer %q gave the address %q; want it refused", answer, got)
		}
	}
}

func TestDescriptionURLAcceptsOnlyTheDeviceItself(t *testing.T) {
	device := netip.MustParseAddr("192.168.1.20")
	accepted := map[string]string{
		"http://192.168.1.20:49152/rootDesc.xml":    "http://192.168.1.20:49152/rootDesc.xml",
		"http://192.168.1.20/desc.xml":              "http://192.168.1.20:80/desc.xml",
		"http://192.168.1.20:5000/ssdp/desc?id=7&x": "http://192.168.1.20:5000/ssdp/desc?id=7&x",
		"http://192.168.1.20:8080":                  "http://192.168.1.20:8080",
		"http://[::ffff:192.168.1.20]:8080/d.xml":   "http://192.168.1.20:8080/d.xml",
	}
	for location, want := range accepted {
		got, err := descriptionURL(location, device)
		if err != nil || got.String() != want {
			t.Errorf("descriptionURL(%q) = %v, %v; want %q", location, got, err, want)
		}
	}
	refused := map[string]string{
		"another address":            "http://192.168.1.21:49152/rootDesc.xml",
		"the router":                 "http://192.168.1.1/rootDesc.xml",
		"an address on the internet": "http://203.0.113.9/rootDesc.xml",
		"a cloud metadata address":   "http://169.254.169.254/latest/meta-data/",
		"this machine":               "http://127.0.0.1:8080/admin",
		"a name":                     "http://printer.local:49152/rootDesc.xml",
		"a name that looks close":    "http://192.168.1.20.example.com/rootDesc.xml",
		"the address as one number":  "http://3232235796/rootDesc.xml",
		"the address in hexadecimal": "http://0xc0.0xa8.0x01.0x14/rootDesc.xml",
		"the address after a user":   "http://192.168.1.20@203.0.113.9/rootDesc.xml",
		"a user and a password":      "http://admin:admin@192.168.1.20/rootDesc.xml",
		"HTTPS":                      "https://192.168.1.20/rootDesc.xml",
		"a file":                     "file:///etc/passwd",
		"FTP":                        "ftp://192.168.1.20/rootDesc.xml",
		"no scheme":                  "//192.168.1.20/rootDesc.xml",
		"a path only":                "/rootDesc.xml",
		"an opaque address":          "http:192.168.1.20/rootDesc.xml",
		"port zero":                  "http://192.168.1.20:0/rootDesc.xml",
		"a port too large":           "http://192.168.1.20:70000/rootDesc.xml",
		"a port that is not one":     "http://192.168.1.20:http/rootDesc.xml",
		"IPv6 for an IPv4 device":    "http://[fe80::1]:80/rootDesc.xml",
		"nothing":                    "",
		"control characters":         "http://192.168.1.20/\x1b[31m\r\nHost: evil",
		"too long":                   "http://192.168.1.20/" + strings.Repeat("a", maxLocationLen),
	}
	for name, location := range refused {
		if got, err := descriptionURL(location, device); !errors.Is(err, errLocation) {
			t.Errorf("%s (%q) gave %v, %v; want it refused", name, location, got, err)
		}
	}
}

func TestDescriptionURLKeepsALinkLocalZone(t *testing.T) {
	device := netip.MustParseAddr("fe80::1%en0")
	got, err := descriptionURL("http://[fe80::1]:49152/desc.xml", device)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "[fe80::1%en0]:49152" {
		t.Errorf("host %q; want the device's own address with its zone, so the connection uses the right interface", got.Host)
	}
	if _, err := descriptionURL("http://[fe80::2]:49152/desc.xml", device); !errors.Is(err, errLocation) {
		t.Errorf("another link-local address gave %v; want it refused", err)
	}
}

func FuzzSearchAnswer(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.20:49152/rootDesc.xml\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://[::1]:1/\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\nlocation: http://192.168.1.20@evil.example/\n"))
	device := netip.MustParseAddr("192.168.1.20")
	f.Fuzz(func(t *testing.T, answer []byte) {
		location, ok := searchAnswerLocation(answer)
		if !ok {
			return
		}
		target, err := descriptionURL(location, device)
		if err != nil {
			return
		}
		// Whatever the answer said, the only host ever fetched from is
		// the device.
		host, err := netip.ParseAddrPort(target.Host)
		if err != nil || host.Addr() != device || target.Scheme != "http" || target.User != nil {
			t.Fatalf("answer %q would be fetched from %q", answer, target)
		}
	})
}
