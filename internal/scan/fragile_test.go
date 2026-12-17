package scan

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/probe"
)

// Fragile-port test settings. The identifier sees the port numbers below;
// the server itself listens on an ephemeral loopback port.
const (
	fragileModbusPort  = 502
	fragilePrinterPort = 9100
	fragileProbeWait   = 300 * time.Millisecond
	fragileGreeting    = 100 * time.Millisecond
	// fragileReadLimit caps what the recording server keeps of one request.
	fragileReadLimit = 4096
)

// modbusDeviceIDRequest is the request the Modbus probe sends (see
// probe.modbusDeviceID): Read Device Identification, basic objects.
var modbusDeviceIDRequest = []byte{0, 1, 0, 0, 0, 5, 0, 0x2B, 0x0E, 0x01, 0x00}

// recordingServer accepts every connection, never answers, and keeps the
// first bytes each connection sent, so a test can see every request a port
// was asked.
type recordingServer struct {
	mu       sync.Mutex
	requests [][]byte
}

// listenRecording starts a recordingServer on loopback and returns it with
// its port.
func listenRecording(t *testing.T) (*recordingServer, int) {
	t.Helper()
	rs := &recordingServer{}
	port := listen(t, func(c net.Conn) {
		buf := make([]byte, fragileReadLimit)
		_ = c.SetReadDeadline(time.Now().Add(fragileProbeWait))
		n, _ := c.Read(buf)
		if n > 0 {
			rs.mu.Lock()
			rs.requests = append(rs.requests, append([]byte(nil), buf[:n]...))
			rs.mu.Unlock()
		}
	})
	return rs, port
}

// sent returns a copy of every non-empty request received.
func (rs *recordingServer) sent() [][]byte {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([][]byte(nil), rs.requests...)
}

// identifyAs runs one identification against the recording server, with the
// identifier told the port is portNumber.
func identifyAs(t *testing.T, port, portNumber int, probeFragile bool) Identification {
	t.Helper()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: fragileProbeWait, GreetingWait: fragileGreeting, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb, ProbeFragilePorts: probeFragile}
	return id.Identify(context.Background(), probe.Target{
		Address:    net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		HostHeader: "127.0.0.1",
		Port:       portNumber,
	})
}

// TestFragileModbusPortHearsOnlyModbus checks that a silent port numbered
// 502 is sent the Modbus request and nothing else: no TLS handshake, no GET
// and no probe written for another protocol, which have stopped real
// controllers and stall a Modbus emulator.
func TestFragileModbusPortHearsOnlyModbus(t *testing.T) {
	rs, port := listenRecording(t)
	got := identifyAs(t, port, fragileModbusPort, false)
	sent := rs.sent()
	if len(sent) != 1 || !bytes.Equal(sent[0], modbusDeviceIDRequest) {
		t.Fatalf("port 502 was sent %d request(s), want only the Modbus request: %q", len(sent), sent)
	}
	if !got.KeptToOwnProtocol {
		t.Error("identification does not state that the port was kept to its own protocol")
	}
}

// Industrial ports with probes of their own, and the first request each
// probe sends: the ISO transport connection request of the S7 probe
// (probe.s7Identify), which a silent port never confirms, and the
// EtherNet/IP ListIdentity request (probe.enipListIdentityProbe).
const (
	fragileS7Port   = 102
	fragileENIPPort = 44818
)

var (
	s7ConnectionRequest = []byte{0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00,
		0xC0, 0x01, 0x0A, 0xC1, 0x02, 0x01, 0x00, 0xC2, 0x02, 0x01, 0x02}
	enipListIdentityRequest = append([]byte{0x63, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "RaadMap\x00\x00\x00\x00\x00"...)
)

// TestFragileIndustrialPortsHearOnlyTheirOwnProtocol checks that a silent
// port numbered 102 is sent the S7 connection request alone, which goes no
// further unconfirmed, and one numbered 44818 the ListIdentity request
// alone.
func TestFragileIndustrialPortsHearOnlyTheirOwnProtocol(t *testing.T) {
	for _, c := range []struct {
		port    int
		request []byte
	}{{fragileS7Port, s7ConnectionRequest}, {fragileENIPPort, enipListIdentityRequest}} {
		rs, port := listenRecording(t)
		got := identifyAs(t, port, c.port, false)
		sent := rs.sent()
		if len(sent) != 1 || !bytes.Equal(sent[0], c.request) {
			t.Errorf("port %d was sent %d request(s), want only its own: %q", c.port, len(sent), sent)
		}
		if !got.KeptToOwnProtocol {
			t.Errorf("port %d: identification does not state that it was kept to its own protocol", c.port)
		}
	}
}

// TestFragilePrinterPortHearsNothing checks that a raw printer port, which
// no probe is written for, is only waited on: anything sent would print.
func TestFragilePrinterPortHearsNothing(t *testing.T) {
	rs, port := listenRecording(t)
	got := identifyAs(t, port, fragilePrinterPort, false)
	if sent := rs.sent(); len(sent) != 0 {
		t.Fatalf("port 9100 was sent %d request(s), want none: %q", len(sent), sent)
	}
	if !got.KeptToOwnProtocol {
		t.Error("identification does not state that the port was kept to its own protocol")
	}
}

// TestProbeFragilePortsSendsEveryProbe checks that the operator's override
// restores the full probe sequence on a fragile port.
func TestProbeFragilePortsSendsEveryProbe(t *testing.T) {
	rs, port := listenRecording(t)
	got := identifyAs(t, port, fragileModbusPort, true)
	if sent := rs.sent(); len(sent) < 2 {
		t.Fatalf("with --probe-fragile-ports port 502 was sent %d request(s), want the full sequence", len(sent))
	}
	if got.KeptToOwnProtocol {
		t.Error("identification is marked as kept to its own protocol although every probe was allowed")
	}
}

// TestFragilePortsListed checks the table holds the ports the help text
// names by number, and none of the ordinary ports beside them. The full
// table is held to docs/RESPONSIBLE_USE.md by probe.TestFragilePortsDocumented.
func TestFragilePortsListed(t *testing.T) {
	for _, port := range []int{102, 502, 2404, 4840, 20000, 44818, 9100, 9107} {
		if !probe.Fragile(port) {
			t.Errorf("port %d is not fragile", port)
		}
	}
	for _, port := range []int{22, 80, 443, 5020, 9108} {
		if probe.Fragile(port) {
			t.Errorf("port %d is fragile, want an ordinary port", port)
		}
	}
}

// TestIdentifiedFragilePortIsNotMarked checks that a fragile port its own
// protocol, or its greeting, identified carries no note saying it was left
// unidentified, at the default depth and at full depth, where every probe
// may run and done never reports true.
func TestIdentifiedFragilePortIsNotMarked(t *testing.T) {
	port := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(fragileProbeWait))
		_, _ = c.Read(make([]byte, fragileReadLimit))
	})
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, exhaustive := range []bool{false, true} {
		runner := probe.NewRunner(probe.Config{Timeout: fragileProbeWait, GreetingWait: fragileGreeting, UserAgent: probe.DefaultUserAgent})
		id := Identifier{Runner: runner, DB: fdb, Exhaustive: exhaustive}
		got := id.Identify(context.Background(), probe.Target{
			Address:    net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			HostHeader: "127.0.0.1",
			Port:       fragileModbusPort,
		})
		if got.Match == nil {
			t.Fatalf("exhaustive=%v: the greeting identified nothing", exhaustive)
		}
		if got.KeptToOwnProtocol {
			t.Errorf("exhaustive=%v: an identified port is marked as left unidentified", exhaustive)
		}
	}
}

// TestScannerPassesTheFragileOverride checks that the scan's option reaches
// the identifier it builds, and that the default keeps fragile ports safe.
func TestScannerPassesTheFragileOverride(t *testing.T) {
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{false, true} {
		s, err := New(Config{Rate: testRate, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: fragileProbeWait,
			Identify: true, DB: fdb, ProbeFragilePorts: want})
		if err != nil {
			t.Fatal(err)
		}
		if got := s.identifier().ProbeFragilePorts; got != want {
			t.Errorf("Config.ProbeFragilePorts %v gave an identifier with %v", want, got)
		}
	}
}
