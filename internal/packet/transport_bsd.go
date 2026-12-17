//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package packet

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
)

// bsdTransport is the transport on macOS and the BSD family.
//
// There a raw socket is not handed the TCP packets the machine receives
// (the kernel keeps those for its own TCP), so replies are read where
// bpf(4) offers them: from a packet filter device attached to the
// interface the probes leave by. One device is attached for each interface
// a scan uses, the first time a target behind it is asked about, and what
// it captures is read frame by frame (bpf.go), TCP and ICMP alike.
type bsdTransport struct {
	*sender
	deliver func(Reply)
	// mu guards captures, the devices attached so far by interface name,
	// and routes, the interface each source address was found on.
	mu       sync.Mutex
	captures map[string]*capture
	routes   map[netip.Addr]string
	closing  sync.Once
}

// Open opens the sockets of a packet scan. Every packet read that could be
// a reply is passed to deliver, from several goroutines. It returns
// ErrPermission when the program may not open a raw socket or the packet
// filter device.
func Open(deliver func(Reply)) (Transport, error) {
	// The device is opened once here and closed again, to learn before
	// anything is sent whether this program may read it.
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	_ = syscall.Close(fd)
	s, err := openSender()
	if err != nil {
		return nil, err
	}
	return &bsdTransport{
		sender: s, deliver: deliver,
		captures: make(map[string]*capture), routes: make(map[netip.Addr]string),
	}, nil
}

// PermissionHelp says what a packet scan needs on this system.
func PermissionHelp() string {
	return "run RaadMap as root (for example with sudo): it needs a raw socket to send its segments " +
		"and read access to the packet filter device (/dev/bpf) to see the replies"
}

// Local returns the address and port segments to dst leave from, and makes
// sure replies from dst are being read before the caller sends.
func (t *bsdTransport) Local(dst netip.Addr) (netip.AddrPort, error) {
	local, err := t.local(dst)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if err := t.watch(local.Addr(), dst); err != nil {
		return netip.AddrPort{}, err
	}
	return local, nil
}

// watch attaches a device to the interface that segments from source to
// dst cross, unless one is attached already.
func (t *bsdTransport) watch(source, dst netip.Addr) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	iface, known := t.routes[source]
	if !known {
		var err error
		if iface, err = interfaceOf(source, plain(dst)); err != nil {
			return err
		}
		t.routes[source] = iface
	}
	if t.captures[iface] != nil {
		return nil
	}
	c, err := startCapture(iface, t.deliver)
	if err != nil {
		return err
	}
	t.captures[iface] = c
	return nil
}

// interfaceOf names the interface that traffic from source to dst crosses:
// the one that holds the source address, or the loopback interface when
// the destination is this machine itself, whose traffic never reaches
// another interface whatever address it is sent to.
func interfaceOf(source, dst netip.Addr) (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	toSelf := source == dst || dst.IsLoopback()
	holder := ""
	for _, iface := range interfaces {
		if toSelf && iface.Flags&net.FlagLoopback != 0 {
			return iface.Name, nil
		}
		if holder == "" && holds(iface, source) {
			holder = iface.Name
		}
	}
	if holder == "" {
		return "", fmt.Errorf("packet: no interface holds the address %s that segments leave from", source)
	}
	return holder, nil
}

// holds reports whether an interface has the address.
func holds(iface net.Interface, addr netip.Addr) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil && plain(prefix.Addr()) == addr {
			return true
		}
	}
	return false
}

// SendTCP sends one TCP segment to dst.
func (t *bsdTransport) SendTCP(dst netip.Addr, segment []byte) error {
	return t.sendTCP(dst, segment)
}

// SendIP sends one packet of any protocol to dst. The capture of the
// interface towards dst was attached by Local, which a scan asks first.
func (t *bsdTransport) SendIP(dst netip.Addr, proto, hops uint8, payload []byte) error {
	return t.sendIP(dst, proto, hops, payload)
}

// Close stops the captures and releases the sockets.
func (t *bsdTransport) Close() error {
	t.closing.Do(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for _, c := range t.captures {
			c.stop()
		}
		t.sender.close()
	})
	return nil
}
