package probe

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTraceIsToldOfEveryRequestAndAnswer sends the HTTP probe to a server
// on this machine and checks that the trace holds the request as it was
// sent and the answer as it was read, each with its size and no more than
// its first bytes.
func TestTraceIsToldOfEveryRequestAndAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	body := strings.Repeat("x", 4*TraceMaxBytes)
	reply := "HTTP/1.1 200 OK\r\nServer: lab\r\nContent-Length: 256\r\nConnection: close\r\n\r\n" + body
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Read the request's first line before answering.
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = c.Write([]byte(reply))
	}()
	var mu sync.Mutex
	var steps []Trace
	r := NewRunner(Config{Timeout: 2 * time.Second, IdleGap: 100 * time.Millisecond, UserAgent: "lab", Trace: func(step Trace) {
		mu.Lock()
		defer mu.Unlock()
		steps = append(steps, step)
	}})
	resp, err := r.Run(context.Background(), Target{Address: ln.Addr().String(), HostHeader: "127.0.0.1"}, HTTPGet())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(steps) != 2 {
		t.Fatalf("%d steps traced, want the request and the answer: %+v", len(steps), steps)
	}
	sent, read := steps[0], steps[1]
	if !sent.Sent || sent.Probe != IDHTTPGet || sent.Address != ln.Addr().String() || !strings.HasPrefix(string(sent.Data), "GET / HTTP/1.1\r\n") {
		t.Errorf("the request traced: %+v", sent)
	}
	if read.Sent || read.Size != len(resp.Data) || len(read.Data) != TraceMaxBytes || !strings.HasPrefix(string(read.Data), "HTTP/1.1 200 OK\r\n") {
		t.Errorf("the answer traced: sent %t, size %d (the answer has %d bytes), %d bytes kept: %q", read.Sent, read.Size, len(resp.Data), len(read.Data), read.Data)
	}
	if sent.Size <= 0 || len(sent.Data) > TraceMaxBytes {
		t.Errorf("the request traced has size %d and keeps %d bytes", sent.Size, len(sent.Data))
	}
}

// TestASilentPortIsTracedAsNothing checks that a port which says nothing
// is traced as an answer of no bytes, and that a Runner with no trace asked
// for runs as before.
func TestASilentPortIsTracedAsNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	var mu sync.Mutex
	var steps []Trace
	traced := NewRunner(Config{Timeout: 100 * time.Millisecond, Trace: func(step Trace) {
		mu.Lock()
		defer mu.Unlock()
		steps = append(steps, step)
	}})
	if _, err := traced.Run(context.Background(), Target{Address: ln.Addr().String()}, Greeting()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(steps) != 1 || steps[0].Sent || steps[0].Size != 0 || steps[0].Probe != IDGreeting {
		t.Errorf("the silence traced: %+v", steps)
	}
	mu.Unlock()
	plain := NewRunner(Config{Timeout: 100 * time.Millisecond})
	if _, err := plain.Run(context.Background(), Target{Address: ln.Addr().String()}, Greeting()); err != nil {
		t.Errorf("a Runner with no trace: %v", err)
	}
}
