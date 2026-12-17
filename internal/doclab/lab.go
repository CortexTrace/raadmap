package doclab

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// Address is the one address the stand-ins listen on and the examples scan.
const Address = "127.0.0.1"

// The ports of the laboratory. They are fixed, so that an example's command
// line and its output name the same ports on every run, and they lie below
// every range an operating system hands out to outgoing connections, so
// that no other test's listener can land on one.
//
// The examples of docs/OUTPUT.md scan RangeFirst to RangeLast: three ports
// with a stand-in behind them and seven with nothing. The README's example
// scans PortSSH, PortMail and PortIdle by name.
const (
	// RangeFirst and RangeLast bound the range the examples scan.
	RangeFirst = 20020
	RangeLast  = 20029
	// PortSSH is the stand-in SSH server.
	PortSSH = 20022
	// PortWeb is the stand-in web application behind a front server,
	// inside TLS.
	PortWeb = 20024
	// PortShop is the stand-in web application nothing in the database
	// names.
	PortShop = 20028
	// PortMail is the stand-in mail server. It lies outside the range, so
	// that the examples which scan the range do not show it.
	PortMail = 20125
	// PortIdle has nothing behind it, for an example that shows a closed
	// port by name.
	PortIdle = 20129
	// PortUDPAnswering is the UDP stand-in that answers whatever it is
	// sent, and PortUDPSilent the one that listens and never answers. They
	// are UDP ports of the range the examples scan; the TCP ports of the
	// same numbers have nothing behind them. Every other UDP port of the
	// range has nothing behind it either, so a UDP scan of the range shows
	// an open port, a silent one and closed ones.
	PortUDPAnswering = 20023
	PortUDPSilent    = 20027
)

// Waiting for a port another run holds.
const (
	// portWait is how long Start waits for the laboratory's ports. Two
	// runs of the tests on one machine take turns: the second waits here
	// until the first has closed its stand-ins.
	portWait = 2 * time.Minute
	// portRetry is the pause between two attempts to take a port.
	portRetry = 100 * time.Millisecond
)

// Lab is the running stand-ins. Close stops them.
type Lab struct {
	// listeners are the stand-ins' listeners, in the order they were
	// opened.
	listeners []net.Listener
	// packets are the sockets of the UDP stand-ins.
	packets []net.PacketConn
	// serving counts the goroutines that accept connections and read
	// datagrams.
	serving sync.WaitGroup
}

// service is one stand-in: the port it listens on and how it answers one
// connection.
type service struct {
	// port is the stand-in's port on Address.
	port int
	// wrap, when set, puts the listener inside another, which is how the
	// web application gets its TLS.
	wrap func(net.Listener) (net.Listener, error)
	// answer speaks to one client and returns when it has finished. The
	// caller closes the connection.
	answer func(net.Conn)
}

// services lists the stand-ins in the order of their ports. Start takes the
// ports in this order, which is what lets two runs take turns without
// either holding a port the other waits for.
func services() []service {
	return []service{
		{port: PortSSH, answer: answerSSH},
		{port: PortWeb, wrap: insideTLS, answer: answerWeb(frontedApplication)},
		{port: PortShop, answer: answerWeb(unnamedApplication)},
		{port: PortMail, answer: answerMail},
	}
}

// Start opens every stand-in and returns once all of them accept
// connections. It waits for a port another run of the tests holds, up to
// portWait, and fails when a port of the laboratory that should have
// nothing behind it is in use by another program, because an example would
// then show a port that is not the laboratory's.
func Start(ctx context.Context) (*Lab, error) {
	lab := &Lab{}
	for _, s := range services() {
		listener, err := listen(ctx, s.port)
		if err != nil {
			lab.Close()
			return nil, err
		}
		if s.wrap != nil {
			if listener, err = s.wrap(listener); err != nil {
				lab.Close()
				return nil, fmt.Errorf("the stand-in on port %d: %w", s.port, err)
			}
		}
		lab.listeners = append(lab.listeners, listener)
		lab.serving.Add(1)
		go lab.serve(listener, s.answer)
	}
	// Checked only now: holding the stand-ins' ports means no other run of
	// the tests is scanning the range, so trying its idle ports for a
	// moment cannot show up in another run's example.
	if err := lab.startDatagrams(ctx); err != nil {
		lab.Close()
		return nil, err
	}
	if err := idlePortsAreFree(); err != nil {
		lab.Close()
		return nil, err
	}
	return lab, nil
}

// udpAnswer is what the answering UDP stand-in sends back: a line no real
// service sends, so that nothing in the database names it.
const udpAnswer = "a stand-in of the documentation's laboratory\n"

// udpReadLimit is the size of the buffer a UDP stand-in reads into.
const udpReadLimit = 2048

// startDatagrams opens the two UDP stand-ins, waiting for a port another
// run of the tests holds as listen does.
func (l *Lab) startDatagrams(ctx context.Context) error {
	for port, answer := range map[int]string{PortUDPAnswering: udpAnswer, PortUDPSilent: ""} {
		conn, err := listenPacket(ctx, port)
		if err != nil {
			return err
		}
		l.packets = append(l.packets, conn)
		l.serving.Add(1)
		go l.serveDatagrams(conn, answer)
	}
	return nil
}

// serveDatagrams reads every datagram sent to a UDP stand-in and sends
// answer back when it is not empty.
func (l *Lab) serveDatagrams(conn net.PacketConn, answer string) {
	defer l.serving.Done()
	buf := make([]byte, udpReadLimit)
	for {
		_, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if answer != "" {
			_, _ = conn.WriteTo([]byte(answer), from)
		}
	}
}

// listenPacket opens a UDP port of the laboratory, waiting as listen does.
func listenPacket(ctx context.Context, port int) (net.PacketConn, error) {
	deadline := time.Now().Add(portWait)
	for {
		conn, err := net.ListenPacket("udp", hostPort(port))
		if err == nil {
			return conn, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("UDP port %d of %s, which the documentation's examples need, stayed in use for %s: %w",
				port, Address, portWait, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(portRetry):
		}
	}
}

// Close stops the stand-ins and waits until none accepts a connection any
// more. It is safe to call on a laboratory that was only partly started.
func (l *Lab) Close() {
	for _, listener := range l.listeners {
		_ = listener.Close()
	}
	for _, conn := range l.packets {
		_ = conn.Close()
	}
	l.serving.Wait()
}

// serve hands each connection to answer on a goroutine of its own, until
// the listener is closed.
func (l *Lab) serve(listener net.Listener, answer func(net.Conn)) {
	defer l.serving.Done()
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// One client's failed handshake must not stop the stand-in.
			continue
		}
		go func() {
			defer conn.Close()
			answer(conn)
		}()
	}
}

// listen takes one port of the laboratory, waiting while another run of the
// tests holds it.
func listen(ctx context.Context, port int) (net.Listener, error) {
	deadline := time.Now().Add(portWait)
	for {
		listener, err := net.Listen("tcp", hostPort(port))
		if err == nil {
			return listener, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("port %d of %s, which the documentation's examples need, stayed in use for %s: %w",
				port, Address, portWait, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(portRetry):
		}
	}
}

// idlePorts returns the laboratory's ports that have no stand-in: the rest
// of the range the examples scan, and PortIdle.
func idlePorts() []int {
	taken := map[int]bool{}
	for _, s := range services() {
		taken[s.port] = true
	}
	var idle []int
	for port := RangeFirst; port <= RangeLast; port++ {
		if !taken[port] {
			idle = append(idle, port)
		}
	}
	return append(idle, PortIdle)
}

// idlePortsAreFree reports an error naming the first port that should have
// nothing behind it and has something.
func idlePortsAreFree() error {
	for _, port := range idlePorts() {
		listener, err := net.Listen("tcp", hostPort(port))
		if err != nil {
			return fmt.Errorf("port %d of %s must have nothing behind it for the documentation's examples, "+
				"and another program is using it: %w", port, Address, err)
		}
		_ = listener.Close()
	}
	return nil
}

// hostPort joins Address and a port.
func hostPort(port int) string {
	return net.JoinHostPort(Address, strconv.Itoa(port))
}
