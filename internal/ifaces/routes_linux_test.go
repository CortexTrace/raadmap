//go:build linux

package ifaces

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

// attr builds one attribute of a route as the kernel gives it.
func attr(kind uint16, value []byte) syscall.NetlinkRouteAttr {
	return syscall.NetlinkRouteAttr{Attr: syscall.RtAttr{Type: kind}, Value: value}
}

// number writes a number as an attribute carries it.
func number(n uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, n)
}

// TestRouteOfReadsTheAttributesOfARoute holds the reading of one route to
// rtnetlink(7): the destination with the prefix length of the header, the
// gateway, the interface by its index and the priority as the metric; and
// a route with no destination as the default route of its family.
func TestRouteOfReadsTheAttributesOfARoute(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("no interface named lo: %v", err)
	}
	names := map[int]string{}
	got, ok := routeOf(routeHeader{family: syscall.AF_INET, prefixBits: 24}, []syscall.NetlinkRouteAttr{
		attr(syscall.RTA_DST, []byte{192, 0, 2, 0}),
		attr(syscall.RTA_GATEWAY, []byte{192, 0, 2, 1}),
		attr(syscall.RTA_OIF, number(uint32(loopback.Index))),
		attr(syscall.RTA_PRIORITY, number(100)),
	}, names)
	want := Route{Destination: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "lo", Metric: 100, HasMetric: true}
	if !ok || got != want {
		t.Errorf("got %+v (%t), want %+v", got, ok, want)
	}
	for family, block := range map[uint8]string{syscall.AF_INET: "0.0.0.0/0", syscall.AF_INET6: "::/0"} {
		got, ok := routeOf(routeHeader{family: family}, []syscall.NetlinkRouteAttr{attr(syscall.RTA_OIF, number(uint32(loopback.Index)))}, names)
		if !ok || got.Destination != netip.MustParsePrefix(block) || got.Gateway.IsValid() || got.HasMetric {
			t.Errorf("a route with no destination: %+v (%t), want the default route %s, on link", got, ok, block)
		}
	}
	if _, ok := routeOf(routeHeader{family: syscall.AF_PACKET}, nil, names); ok {
		t.Error("a route of a family that is neither IPv4 nor IPv6 was listed")
	}
	if header := readHeader([]byte{syscall.AF_INET6, 64, 0, 0, syscall.RT_TABLE_MAIN, 0, 0, syscall.RTN_UNICAST, 0, 0, 0, 0}); header != (routeHeader{family: syscall.AF_INET6, prefixBits: 64, table: syscall.RT_TABLE_MAIN, kind: syscall.RTN_UNICAST}) {
		t.Errorf("the header read: %+v", header)
	}
}

// Sizes and values of the request that adds a route (rtnetlink(7)).
const (
	routeHeaderSize = 12
	attrHeaderSize  = 4
	// scopeLink is the scope of a destination on the link itself, and
	// protocolStatic marks a route an administrator set.
	scopeLink      = 253
	protocolStatic = 4
)

// changeRoute asks the kernel to add or delete the route to a /24 on the
// loopback interface, and returns the kernel's answer.
func changeRoute(t *testing.T, kind uint16, flags uint16, block [4]byte, index int) error {
	t.Helper()
	sock, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(sock)
	body := []byte{syscall.AF_INET, 24, 0, 0, syscall.RT_TABLE_MAIN, protocolStatic, scopeLink, syscall.RTN_UNICAST, 0, 0, 0, 0}
	for _, a := range []struct {
		kind  uint16
		value []byte
	}{{syscall.RTA_DST, block[:]}, {syscall.RTA_OIF, number(uint32(index))}} {
		body = binary.NativeEndian.AppendUint16(body, uint16(attrHeaderSize+len(a.value)))
		body = binary.NativeEndian.AppendUint16(body, a.kind)
		body = append(body, a.value...)
	}
	message := binary.NativeEndian.AppendUint32(nil, uint32(syscall.SizeofNlMsghdr+len(body)))
	message = binary.NativeEndian.AppendUint16(message, kind)
	message = binary.NativeEndian.AppendUint16(message, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags)
	message = binary.NativeEndian.AppendUint32(message, 1)
	message = binary.NativeEndian.AppendUint32(message, 0)
	message = append(message, body...)
	if err := syscall.Sendto(sock, message, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	reply := make([]byte, syscall.Getpagesize())
	n, _, err := syscall.Recvfrom(sock, reply, 0)
	if err != nil {
		return err
	}
	answers, err := syscall.ParseNetlinkMessage(reply[:n])
	if err != nil {
		return err
	}
	for _, answer := range answers {
		if answer.Header.Type == syscall.NLMSG_ERROR && len(answer.Data) >= 4 {
			if code := int32(binary.NativeEndian.Uint32(answer.Data)); code != 0 {
				return syscall.Errno(-code)
			}
		}
	}
	return nil
}

// TestRoutesListsARouteTheKernelHolds adds a route to a block reserved for
// documentation, on the loopback interface, and checks that Routes reads
// it back from the kernel as it was set. A route on the loopback interface
// leads nowhere but this machine. The test needs the right to change the
// routing table (root with CAP_NET_ADMIN, as in a container started with
// it) and is skipped without it.
func TestRoutesListsARouteTheKernelHolds(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("no interface named lo: %v", err)
	}
	block := [4]byte{198, 51, 100, 0}
	if err := changeRoute(t, syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, block, loopback.Index); err != nil {
		t.Skipf("this process may not add a route (%v)", err)
	}
	t.Cleanup(func() { _ = changeRoute(t, syscall.RTM_DELROUTE, 0, block, loopback.Index) })
	routes, err := Routes()
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParsePrefix("198.51.100.0/24")
	for _, route := range routes {
		if route.Destination == want {
			if route.Interface != "lo" || route.Gateway.IsValid() {
				t.Errorf("the route read back: %+v, want it on lo and on link", route)
			}
			return
		}
	}
	t.Errorf("the route to %s is not among the routes read: %+v", want, routes)
}
