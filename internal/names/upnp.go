package names

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// Bounds on the description a device serves.
const (
	// maxDescriptionBytes is the most bytes of a description that are
	// read. A description is a few kilobytes; one larger than this is
	// refused whole, never read in part.
	maxDescriptionBytes = 64 << 10
	// maxDescriptionDepth is the deepest nesting of elements read. The
	// fields read sit three deep (root, device, field) and a real
	// description nests a few levels more; a deeper one is refused, so a
	// device cannot make the reader hold a long chain of open elements.
	maxDescriptionDepth = 32
	// maxHeaderBytes bounds the HTTP headers of the answer.
	maxHeaderBytes = 16 << 10
)

// The elements of a UPnP device description that are read: the root
// device's own statements (UPnP Device Architecture 1.1, section 2.3).
// Devices nested inside the root device are not read.
const (
	// deviceElement is the root device, a child of the root element.
	deviceElement = "device"
	// The fields read, each a child of the root device.
	friendlyNameElement = "friendlyName"
	manufacturerElement = "manufacturer"
	modelNameElement    = "modelName"
	modelNumberElement  = "modelNumber"
)

// Depths of the elements read, the root element being at depth 1.
const (
	deviceDepth = 2
	fieldDepth  = 3
)

// describe fetches the description at target, an address descriptionURL
// has checked, and reports the friendly name, maker and model it states.
//
// The request goes to the device and nowhere else: the connection is made
// to the checked address whatever the request says, no proxy is used, and
// a redirect is not followed. The whole exchange is bounded by
// DescriptionTimeout and the answer by maxDescriptionBytes.
func (r *Resolver) describe(ctx context.Context, target *url.URL) finding {
	// descriptionURL wrote the host as a literal address and a port, so a
	// host that cannot be read back as one is not fetched. The request is
	// the real network: a test may send it to a loopback address only (see
	// internal/realnet).
	peer, err := netip.ParseAddrPort(target.Host)
	if err != nil || !r.mayFetch(target) {
		return finding{}
	}
	realnet.MayReach("names: an HTTP request", peer.Addr())
	timeout := r.descriptionTimeout
	if timeout <= 0 {
		timeout = DescriptionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return finding{}
	}
	userAgent := r.UserAgent
	if userAgent == "" {
		userAgent = probe.DefaultUserAgent
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "text/xml, application/xml")
	client := descriptionClient(target.Host)
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return finding{}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return finding{}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDescriptionBytes+1))
	if err != nil || len(body) > maxDescriptionBytes {
		return finding{}
	}
	return readDescription(body)
}

// descriptionClient returns an HTTP client that can reach one address
// only. Every connection it makes goes to address, the device's checked
// address and port, even if a request were to name another host.
func descriptionClient(address string) *http.Client {
	dialer := &net.Dialer{}
	transport := &http.Transport{
		// No proxy: the request must reach the device, not a third party.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true, // the size bound then counts what is parsed
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
	return &http.Client{
		Transport: transport,
		// A redirect is another address the device points at. It is not
		// followed; the redirect itself is the answer, and it is not a
		// description.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// readDescription reads the friendly name, maker and model from a device
// description. Everything in it is untrusted: the reader resolves no
// external entity and fetches nothing, and each value is cleaned and
// bounded.
//
// The description is read one token at a time and the reading stops at
// the end of the root device, so what follows is never parsed. Nesting
// deeper than maxDescriptionDepth refuses the description, as does any
// error before the root device ends.
func readDescription(body []byte) finding {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	// Devices write their descriptions carelessly; a stray character
	// should not cost the name. Nothing lenient here is unsafe, because
	// no value is trusted in any case.
	decoder.Strict = false
	decoder.CharsetReader = charsetReader
	fields := map[string]*strings.Builder{
		friendlyNameElement: {}, manufacturerElement: {}, modelNameElement: {}, modelNumberElement: {},
	}
	// open is the element whose text is being read, or nil.
	var open *strings.Builder
	depth, inDevice, seen := 0, false, map[string]bool{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return finding{}
		}
		switch t := token.(type) {
		case xml.StartElement:
			depth++
			if depth > maxDescriptionDepth {
				return finding{}
			}
			switch {
			case depth == deviceDepth && t.Name.Local == deviceElement:
				inDevice = true
			case depth == fieldDepth && inDevice && fields[t.Name.Local] != nil && !seen[t.Name.Local]:
				seen[t.Name.Local] = true
				open = fields[t.Name.Local]
			}
		case xml.EndElement:
			if depth == fieldDepth {
				open = nil
			}
			if depth == deviceDepth && inDevice {
				return descriptionFinding(fields)
			}
			depth--
		case xml.CharData:
			if open != nil && depth == fieldDepth {
				open.Write(t)
			}
		}
	}
}

// descriptionFinding cleans and bounds the fields of the root device.
func descriptionFinding(fields map[string]*strings.Builder) finding {
	var found finding
	found.names = distinct(found.names, cleanText(fields[friendlyNameElement].String()))
	found.details.Maker = cleanText(fields[manufacturerElement].String())
	found.details.Model = modelText(cleanText(fields[modelNameElement].String()), cleanText(fields[modelNumberElement].String()))
	return found
}

// modelText joins a model's name and number, leaving the number out when
// the name already holds it.
func modelText(name, number string) string {
	switch {
	case number == "":
		return name
	case name == "":
		return number
	case strings.Contains(strings.ToLower(name), strings.ToLower(number)):
		return name
	default:
		return cleanText(name + " " + number)
	}
}

// errCharset marks a description in a character set that is not read.
var errCharset = errors.New("the description's character set is not supported")

// singleByteCharsets are the declared character sets read by taking each
// byte as the character of the same number, which is exact for the first
// two and close enough for the third to keep a name readable.
var singleByteCharsets = []string{"us-ascii", "iso-8859-1", "windows-1252"}

// charsetReader lets a description that declares a single-byte Western
// character set be read. The XML reader handles UTF-8 itself.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	for _, known := range singleByteCharsets {
		if strings.EqualFold(charset, known) {
			return &latinReader{input: input}, nil
		}
	}
	return nil, errCharset
}

// latinReader turns single-byte text into UTF-8.
type latinReader struct {
	// input is the single-byte text.
	input io.Reader
	// pending holds UTF-8 not yet handed to the reader.
	pending []byte
}

// Read implements io.Reader.
func (l *latinReader) Read(p []byte) (int, error) {
	if len(l.pending) == 0 {
		// Each byte becomes at most two bytes of UTF-8.
		raw := make([]byte, max(len(p)/utf8.UTFMax, 1))
		n, err := l.input.Read(raw)
		for _, b := range raw[:n] {
			l.pending = utf8.AppendRune(l.pending, rune(b))
		}
		if n == 0 {
			return 0, err
		}
	}
	n := copy(p, l.pending)
	l.pending = l.pending[n:]
	return n, nil
}
