package names

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Multicast DNS as it is used here: one question sent straight to the
// device's port (RFC 6762 section 5.5), from an ordinary port, so the
// device answers this machine alone and repeats the question's identifier
// (section 6.7).
const (
	// mdnsPort is the port a device listens for multicast DNS on, and the
	// port every answer comes from (RFC 6762 sections 5.5 and 6).
	mdnsPort = 5353
	// mdnsSettle is how much longer to listen after the device's first
	// answer. A device may answer the two names asked in two messages,
	// and holds back an answer it shares with other devices for up to 120
	// milliseconds (RFC 6762 section 6).
	mdnsSettle = 250 * time.Millisecond
	// servicesName is the name whose pointer records list the service
	// types a device announces (RFC 6763 section 9).
	servicesName = "_services._dns-sd._udp.local"
	// localDomain is the domain multicast DNS names live in.
	localDomain = "local"
)

// The reverse-lookup domains (RFC 1035 section 3.5 and RFC 3596 section
// 2.5).
const (
	reverseDomain4 = "in-addr.arpa"
	reverseDomain6 = "ip6.arpa"
)

// The shape of a service type: a service label and a transport label
// (RFC 6763 section 7).
const (
	// serviceLabels is how many labels a service type has.
	serviceLabels = 2
	// serviceMark starts both labels.
	serviceMark = "_"
	// maxServiceLabel bounds the service label: the mark and a service
	// name of at most fifteen characters, with room for the longer names
	// some devices use.
	maxServiceLabel = 32
	// serviceCharacters are the characters a service label may hold.
	serviceCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
)

// transportLabels are the two transport labels a service type may end in.
var transportLabels = []string{"_tcp", "_udp"}

// mdns asks the device, by multicast DNS sent to it alone, for the name
// it claims for its address and for the service types it announces.
func (r *Resolver) mdns(ctx context.Context, ip netip.Addr) finding {
	id := uint16(rand.Uint32())
	reverse := reverseName(ip)
	payload, err := buildQuery(id, reverse, servicesName)
	if err != nil {
		return finding{}
	}
	var found finding
	listed := false
	q := question{
		peer:    netip.AddrPortFrom(ip, port(r.ports.mdns, mdnsPort)),
		payload: payload, wait: r.wait(), settle: mdnsSettle, samePort: true,
	}
	r.put(ctx, q, func(answer []byte) bool {
		records, ok := parseAnswer(answer, id)
		if !ok {
			return false
		}
		for _, record := range records {
			if record.kind != typePTR || record.class != classInternet {
				continue
			}
			target, ok := pointerTarget(answer, record)
			switch {
			case !ok:
			case sameName(record.owner, reverse):
				found.names = distinct(found.names, mdnsHostName(target))
			case sameName(record.owner, servicesName):
				listed = true
				found.details.Services = addService(found.details.Services, target)
			}
		}
		return len(found.names) > 0 && listed
	})
	slices.Sort(found.details.Services)
	return found
}

// reverseName returns the name whose pointer record names the host at ip:
// the address's bytes in reverse under in-addr.arpa for IPv4, its
// hexadecimal digits in reverse under ip6.arpa for IPv6.
func reverseName(ip netip.Addr) string {
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	if ip.Is4() {
		bytes := ip.As4()
		for i := len(bytes) - 1; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(bytes[i])))
			b.WriteString(labelSeparator)
		}
		return b.String() + reverseDomain4
	}
	bytes := ip.As16()
	for i := len(bytes) - 1; i >= 0; i-- {
		b.WriteByte(hexDigits[bytes[i]&0x0f])
		b.WriteString(labelSeparator)
		b.WriteByte(hexDigits[bytes[i]>>4])
		b.WriteString(labelSeparator)
	}
	return b.String() + reverseDomain6
}

// mdnsHostName turns the target of a reverse pointer record into a name
// to report. Multicast DNS names may hold any text (RFC 6762 section 16),
// so the name is bounded and kept as the device sent it (safetext.Field),
// not held to a host name's characters; the output formats escape what
// does not print.
func mdnsHostName(labels []string) string {
	return safetext.Field(strings.Join(labels, labelSeparator), maxHostNameLen)
}

// addService adds the service type a pointer record names, such as
// "_ipp._tcp", unless it is malformed, already listed, or the list is
// full. Only a name of the exact shape of a service type under the local
// domain is accepted.
func addService(services []string, labels []string) []string {
	if len(labels) != serviceLabels+1 || !strings.EqualFold(labels[serviceLabels], localDomain) {
		return services
	}
	service, transport := labels[0], strings.ToLower(labels[1])
	if !isServiceLabel(service) || !slices.Contains(transportLabels, transport) {
		return services
	}
	name := service + labelSeparator + transport
	if len(services) >= maxServices || slices.Contains(services, name) {
		return services
	}
	return append(services, name)
}

// isServiceLabel reports whether label is a service label: the mark, then
// letters, digits and hyphens.
func isServiceLabel(label string) bool {
	if !strings.HasPrefix(label, serviceMark) || len(label) < len(serviceMark)+1 || len(label) > maxServiceLabel {
		return false
	}
	for i := 0; i < len(label); i++ {
		if strings.IndexByte(serviceCharacters, label[i]) < 0 {
			return false
		}
	}
	return true
}
