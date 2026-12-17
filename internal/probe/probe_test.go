package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestPostgresStartupMessageLayout(t *testing.T) {
	msg := postgresStartupMessage()
	if got := binary.BigEndian.Uint32(msg); int(got) != len(msg) {
		t.Errorf("length field %d, message %d bytes", got, len(msg))
	}
	if got := binary.BigEndian.Uint32(msg[4:]); got != postgresProtocol3 {
		t.Errorf("protocol %d", got)
	}
	if !bytes.HasSuffix(msg, []byte{0, 0}) || !bytes.Contains(msg, []byte("user\x00raadmap\x00")) {
		t.Errorf("parameters malformed: %q", msg)
	}
}

func TestMQTTPacketLayout(t *testing.T) {
	c := mqttConnectPacket()
	if c[0] != mqttConnect || int(c[1]) != len(c)-2 {
		t.Errorf("CONNECT header %x, length %d", c[:2], len(c))
	}
	if !bytes.Equal(c[2:8], []byte("\x00\x04MQTT")) || c[8] != mqttLevel311 {
		t.Errorf("CONNECT variable header %x", c[2:9])
	}
	s := mqttSubscribePacket()
	if s[0] != mqttSubscribe || int(s[1]) != len(s)-2 || s[len(s)-1] != 0 {
		t.Errorf("SUBSCRIBE malformed %x", s)
	}
}

func TestIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range IDs() {
		if seen[id] {
			t.Errorf("duplicate probe id %s", id)
		}
		seen[id] = true
	}
}

func TestReadStopsWhenServerGoesQuiet(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("220 ready\r\n"))
		time.Sleep(2 * time.Second)
	}()
	r := NewRunner(Config{Timeout: 3 * time.Second, GreetingWait: 3 * time.Second, IdleGap: 100 * time.Millisecond})
	start := time.Now()
	resp, err := r.Run(context.Background(), Target{Address: ln.Addr().String()}, Greeting())
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Data) != "220 ready\r\n" {
		t.Errorf("data %q", resp.Data)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("read waited %s after the server went quiet", elapsed)
	}
}

// TestRunEndsAtContextDeadline sends a probe to a server that accepts and
// never answers, under a context whose deadline is far shorter than the
// probe timeout. The probe must return at the deadline, not the timeout.
func TestRunEndsAtContextDeadline(t *testing.T) {
	const (
		probeTimeout = 3 * time.Second
		deadline     = 200 * time.Millisecond
		margin       = 300 * time.Millisecond
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-stop
	}()
	r := NewRunner(Config{Timeout: probeTimeout, GreetingWait: probeTimeout})
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	start := time.Now()
	if _, err := r.Run(ctx, Target{Address: ln.Addr().String()}, redisInfo); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > deadline+margin {
		t.Errorf("probe ran %s, want it to end at the %s context deadline", elapsed, deadline)
	}
}

func TestMongoCommandLayout(t *testing.T) {
	msg := mongoCommand(mongoHelloID, "hello")
	if got := binary.LittleEndian.Uint32(msg); int(got) != len(msg) {
		t.Errorf("messageLength %d, message %d bytes", got, len(msg))
	}
	if got := binary.LittleEndian.Uint32(msg[12:]); got != mongoOpMsg {
		t.Errorf("opCode %d", got)
	}
	doc := msg[21:]
	if got := binary.LittleEndian.Uint32(doc); int(got) != len(doc) || doc[len(doc)-1] != 0 {
		t.Errorf("BSON length %d for %d bytes", got, len(doc))
	}
	if !bytes.Contains(doc, []byte("\x10hello\x00\x01\x00\x00\x00\x02$db\x00\x06\x00\x00\x00admin\x00")) {
		t.Errorf("command document malformed: %q", doc)
	}
}

func TestBoltHelloLayout(t *testing.T) {
	for _, agent := range []bool{false, true} {
		m := boltHello(agent)
		size := int(binary.BigEndian.Uint16(m))
		if size != len(m)-4 || !bytes.HasSuffix(m, []byte{0, 0}) {
			t.Fatalf("chunk size %d for %d bytes", size, len(m))
		}
		body := m[2 : 2+size]
		entries := 1
		if agent {
			entries = 2
		}
		if body[0] != packTinyStruct|1 || body[1] != boltSigHello || body[2] != packTinyMap|byte(entries) {
			t.Errorf("HELLO header %x", body[:3])
		}
		if !bytes.Contains(body, packString(userAgentProduct)) {
			t.Error("user agent missing")
		}
	}
	if s := packString("bolt_agent_is_long"); s[0] != packString8 || int(s[1]) != len("bolt_agent_is_long") {
		t.Errorf("string8 header %x", s[:2])
	}
}

func TestKafkaRequestLayout(t *testing.T) {
	r := kafkaAPIVersionsRequest()
	if got := binary.BigEndian.Uint32(r); int(got) != len(r)-4 {
		t.Errorf("size %d for %d bytes", got, len(r))
	}
	if binary.BigEndian.Uint16(r[4:]) != kafkaAPIKeyAPIVersions || binary.BigEndian.Uint32(r[8:]) != KafkaCorrelationID {
		t.Errorf("header %x", r[4:12])
	}
}

func TestLDAPRequestLayout(t *testing.T) {
	r := ldapRootDSERequest()
	if r[0] != berSequence || int(r[1]) != len(r)-2 {
		t.Errorf("outer SEQUENCE %x for %d bytes", r[:2], len(r))
	}
	if !bytes.HasPrefix(r[2:], []byte{berInteger, 1, ldapSearchMsgID, ldapSearchReq}) {
		t.Errorf("message id or operation %x", r[2:6])
	}
	if !bytes.Contains(r, []byte("\x87\x0bobjectClass")) || !bytes.HasSuffix(r, []byte("\x30\x06\x04\x01*\x04\x01+")) {
		t.Errorf("filter or attribute list malformed: %x", r)
	}
	if long := ber(berOctetString, make([]byte, 300)); !bytes.HasPrefix(long, []byte{berOctetString, berLongForm2, 1, 44}) {
		t.Errorf("long-form length %x", long[:4])
	}
}

func TestDNSQueryLayout(t *testing.T) {
	q := dnsVersionBindQuery()
	if got := binary.BigEndian.Uint16(q); int(got) != len(q)-2 {
		t.Errorf("TCP length %d for %d bytes", got, len(q))
	}
	if binary.BigEndian.Uint16(q[2:]) != DNSQueryID || binary.BigEndian.Uint16(q[6:]) != dnsQuestions {
		t.Errorf("header %x", q[2:14])
	}
	if !bytes.HasSuffix(q, []byte("\x07version\x04bind\x00\x00\x10\x00\x03")) {
		t.Errorf("question %x", q[14:])
	}
}

func TestSMBNegotiateLayout(t *testing.T) {
	r := smbNegotiateRequest()
	frameLen := int(r[1])<<16 | int(r[2])<<8 | int(r[3])
	msg := r[4:]
	if r[0] != 0 || frameLen != len(msg) {
		t.Fatalf("direct-TCP header %x for %d bytes", r[:4], len(msg))
	}
	if !bytes.HasPrefix(msg, []byte{0xFE, 'S', 'M', 'B', smbHeaderBytes, 0}) {
		t.Errorf("SMB2 header %x", msg[:6])
	}
	req := msg[smbHeaderBytes:]
	if binary.LittleEndian.Uint16(req) != smbNegotiateFixed || int(binary.LittleEndian.Uint16(req[2:])) != len(smbDialects) {
		t.Errorf("negotiate fixed part %x", req[:4])
	}
	offset := int(binary.LittleEndian.Uint32(req[28:]))
	if offset%smbContextAlign != 0 || binary.LittleEndian.Uint16(msg[offset:]) != smbContextPreauth {
		t.Errorf("first negotiate context at %d: %x", offset, msg[offset:offset+2])
	}
	if !bytes.Contains(req[36:36+2*len(smbDialects)], []byte{0x11, 0x03}) {
		t.Error("dialect 3.1.1 not offered")
	}
}

func TestEveryProbeIsReachable(t *testing.T) {
	for _, id := range IDs() {
		if d, isUDP := DatagramByID(id); isUDP {
			if d.Spec == "" {
				t.Errorf("UDP request %s has no specification", id)
			}
			continue
		}
		p, ok := ByID(id)
		if !ok || p.Spec == "" {
			t.Errorf("probe %s has no entry or no specification", id)
		}
	}
	if !LooksLikeHTTP([]byte("HTTP/1.1 404 Not Found\r\n")) || LooksLikeHTTP([]byte("SSH-2.0-x")) {
		t.Error("LooksLikeHTTP misclassifies")
	}
}
