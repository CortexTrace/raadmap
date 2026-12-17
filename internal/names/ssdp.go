package names

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	portset "github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/probe"
)

// The UPnP search (UPnP Device Architecture 1.1, sections 1.3.2 and
// 1.3.3). A control point that knows a device's address may send its
// search to that device alone; the answer names the address of the
// device's description.
const (
	// ssdpPort is the port a device listens for searches on.
	ssdpPort = 1900
	// searchTarget asks for root devices only: one answer for each device,
	// not one for each of its services.
	searchTarget = "upnp:rootdevice"
	// searchDelay is the MX value: the longest, in seconds, a device may
	// wait before answering. A search sent to one device needs none, but a
	// device built to the earlier architecture cannot tell such a search
	// from a multicast one and discards a search without it.
	searchDelay = 1
	// statusOK is how the first line of an answer to a search must end.
	statusOK = " 200 OK"
	// statusLead is how it must begin.
	statusLead = "HTTP/1."
	// locationHeader names the header that holds the description's
	// address.
	locationHeader = "location"
	// headerSeparator splits a header's name from its value.
	headerSeparator = ":"
)

// Rules for the description's address.
const (
	// descriptionScheme is the only scheme a description is fetched with.
	descriptionScheme = "http"
	// defaultHTTPPort is the port an address names when it names none.
	defaultHTTPPort = 80
	// maxLocationLen bounds the address a device may give.
	maxLocationLen = 1024
)

// errLocation marks a description address that will not be fetched.
var errLocation = errors.New("the description address is refused")

// upnp sends one search to the device and, if it answers with the address
// of its description on itself, fetches the description and reports the
// device's friendly name, maker and model.
func (r *Resolver) upnp(ctx context.Context, ip netip.Addr) finding {
	peer := netip.AddrPortFrom(ip, port(r.ports.ssdp, ssdpPort))
	var target *url.URL
	q := question{peer: peer, payload: searchRequest(peer), wait: r.wait()}
	r.put(ctx, q, func(answer []byte) bool {
		location, ok := searchAnswerLocation(answer)
		if !ok {
			return false
		}
		checked, err := descriptionURL(location, ip)
		if err != nil || !r.mayFetch(checked) {
			// The device pointed somewhere that will not be fetched; it
			// may yet send an answer that points at itself, on a port
			// that may be asked.
			return false
		}
		target = checked
		return true
	})
	if target == nil {
		return finding{}
	}
	return r.describe(ctx, target)
}

// searchRequest writes a search for root devices addressed to one device.
// The architecture shapes the USER-AGENT as an operating system, the UPnP
// version and a product. RaadMap names itself in both places: a device's
// owner can see who searched, and nothing about this machine is told.
func searchRequest(peer netip.AddrPort) []byte {
	host := netip.AddrPortFrom(peer.Addr().WithZone(""), peer.Port())
	return fmt.Appendf(nil, "M-SEARCH * HTTP/1.1\r\n"+
		"HOST: %s\r\n"+
		"MAN: \"ssdp:discover\"\r\n"+
		"MX: %d\r\n"+
		"ST: %s\r\n"+
		"USER-AGENT: RaadMap/%s UPnP/1.1 RaadMap/%s\r\n"+
		"\r\n", host, searchDelay, searchTarget, probe.Version, probe.Version)
}

// searchAnswerLocation reads the description's address from the answer to
// a search. It reports false unless the datagram is a "200 OK" answer
// that carries a LOCATION header. The headers are read leniently, one
// line at a time, because devices write them in many ways; nothing but
// the one value is kept.
func searchAnswerLocation(answer []byte) (string, bool) {
	lines := strings.Split(string(answer), "\n")
	status := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(status, statusLead) || !strings.HasSuffix(status, statusOK) {
		return "", false
	}
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, headerSeparator)
		if !found || !strings.EqualFold(strings.TrimSpace(name), locationHeader) {
			continue
		}
		value = strings.TrimSpace(value)
		return value, value != ""
	}
	return "", false
}

// descriptionURL checks the description address a device gave and returns
// it ready to fetch. The address is accepted only when it is a plain HTTP
// address whose host is, as a literal address, the very device that
// answered the search. A name in place of an address, another host,
// another scheme or a user name and password are all refused: a device's
// answer must never be able to send a request anywhere but back to the
// device.
func descriptionURL(location string, device netip.Addr) (*url.URL, error) {
	if len(location) > maxLocationLen {
		return nil, fmt.Errorf("%w: it is longer than %d bytes", errLocation, maxLocationLen)
	}
	u, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("%w: it cannot be read", errLocation)
	}
	if u.Scheme != descriptionScheme || u.User != nil || u.Opaque != "" {
		return nil, fmt.Errorf("%w: it is not a plain %s address", errLocation, descriptionScheme)
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("%w: its host is a name, not an address", errLocation)
	}
	if host.Unmap().WithZone("") != device.Unmap().WithZone("") {
		return nil, fmt.Errorf("%w: it names another address than the device's", errLocation)
	}
	port := uint64(defaultHTTPPort)
	if text := u.Port(); text != "" {
		if port, err = strconv.ParseUint(text, 10, 16); err != nil || port == 0 {
			return nil, fmt.Errorf("%w: its port cannot be read", errLocation)
		}
	}
	// Rebuild the address from the checked parts, so that what is fetched
	// is what was checked: the device's own address, the port it named.
	return &url.URL{
		Scheme:   descriptionScheme,
		Host:     netip.AddrPortFrom(device.Unmap(), uint16(port)).String(),
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}, nil
}

// mayFetch reports whether a checked description address may be fetched:
// its port is neither one the run excludes for TCP nor a fragile port (see
// probe.Fragile), where a printer prints what it is sent and a controller
// may stop on a request in another protocol. The port is the device's
// choice, so it is held to the rules every port the run sends to is held
// to. The device is still reported; only its description is not read.
func (r *Resolver) mayFetch(target *url.URL) bool {
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		return false
	}
	return !r.Excluded.Has(portset.TCP, port) && !probe.Fragile(port)
}
