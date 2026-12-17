package main

import (
	"context"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/probe"
)

func TestRegexLiteralMatchesItsInput(t *testing.T) {
	in := []byte("R\x00\x00\x00\x17$SYS/a.b(c)\r\n")
	re := regexp.MustCompile("^" + regexLiteral(in) + "$")
	if !re.Match(in) {
		t.Errorf("%s does not match its own input", re)
	}
}

func TestDraftCapturesVersion(t *testing.T) {
	c := config{family: "demo"}
	e := draft(c, "demo:1@sha256:00", 0, probe.Response{Probe: probe.IDHTTPGet, Data: []byte("HTTP/1.1 200 OK\r\nServer: demo/4.5.6\r\n\r\n")})
	m := regexp.MustCompile(e.Match).FindStringSubmatch("Server: demo/4.5.6")
	if m == nil || m[1] != "4.5.6" || e.Product != "demo" || e.Service != "http" {
		t.Errorf("draft %+v", e)
	}
	if err := e.Validate(probe.IDs()); err != nil {
		t.Errorf("draft should be a valid entry: %v", err)
	}
}

func TestRepository(t *testing.T) {
	cases := map[string]string{
		"redis:7-alpine":         "redis",
		"valkey/valkey:8-alpine": "valkey/valkey",
		"registry:5000/img:1.0":  "registry:5000/img",
		"registry:5000/img":      "registry:5000/img",
	}
	for in, want := range cases {
		if got := repository(in); got != want {
			t.Errorf("repository(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNamePattern(t *testing.T) {
	for _, ok := range []string{"redis-7", "openssh-alpine-3.20"} {
		if !namePattern.MatchString(ok) {
			t.Errorf("%q should be allowed", ok)
		}
	}
	for _, bad := range []string{"", "Redis", "a b", "../x", "-x"} {
		if namePattern.MatchString(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestMaskPrivateAddresses(t *testing.T) {
	cases := map[string]string{
		`"client_ip":"172.17.0.1","port":4222`: `"client_ip":"000.00.0.0","port":4222`,
		"from 192.168.65.1.":                   "from 000.000.00.0.",
		"10.1.2.3:443 and 127.0.0.1":           "00.0.0.0:443 and 127.0.0.1",
		"5.5.5-10.11.20-MariaDB":               "5.5.5-10.11.20-MariaDB",
		"version 10.0.17763.1 build":           "version 10.0.17763.1 build",
		"public 203.0.113.7 stays":             "public 203.0.113.7 stays",
	}
	for in, want := range cases {
		if got := string(maskPrivateAddresses([]byte(in))); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestPageDraftsProposeTitleAndGenerator(t *testing.T) {
	c := config{family: "demo"}
	page := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" +
		`<html><head><title>Demo (Shop)</title><meta name="generator" content="DemoCMS 1.2"></head>`
	drafts := pageDrafts(c, "demo:1@sha256:00", 3, probe.Response{Probe: probe.IDHTTPGet, Data: []byte(page)})
	if len(drafts) != 2 {
		t.Fatalf("got %d drafts, want a title and a generator draft", len(drafts))
	}
	for _, d := range drafts {
		if err := d.Validate(probe.IDs()); err != nil {
			t.Errorf("draft %s should be a valid entry: %v", d.ID, err)
		}
	}
	if drafts[0].Part != "title" || !regexp.MustCompile(drafts[0].Match).MatchString("Demo (Shop)") {
		t.Errorf("title draft %+v", drafts[0])
	}
	if drafts[1].Part != "generator" || !regexp.MustCompile(drafts[1].Match).MatchString("DemoCMS 1.2") {
		t.Errorf("generator draft %+v", drafts[1])
	}
	if got := pageDrafts(c, "demo:1@sha256:00", 0, probe.Response{Probe: probe.IDGreeting, Data: []byte("SSH-2.0-x\r\n")}); got != nil {
		t.Errorf("an answer that is not HTTP produced drafts: %+v", got)
	}
}

func TestKeepFlagIsBounded(t *testing.T) {
	base := []string{"-image", "demo:1", "-name", "demo", "-port", "80", "-family", "demo"}
	if c, err := parse(base, io.Discard); err != nil || c.keep != defaultKeepBytes {
		t.Errorf("default keep = %d, %v", c.keep, err)
	}
	for _, bad := range []string{"0", "-5", "999999"} {
		if _, err := parse(append([]string{"-keep", bad}, base...), io.Discard); err == nil {
			t.Errorf("-keep %s accepted", bad)
		}
	}
}

func TestSettleFlagIsBounded(t *testing.T) {
	base := []string{"-image", "demo:1", "-name", "demo", "-port", "80", "-family", "demo"}
	if c, err := parse(base, io.Discard); err != nil || c.settle != defaultSettleDelay {
		t.Errorf("default settle = %s, %v", c.settle, err)
	}
	if c, err := parse(append([]string{"-settle", "45s"}, base...), io.Discard); err != nil || c.settle != 45*time.Second {
		t.Errorf("-settle 45s = %s, %v", c.settle, err)
	}
	for _, bad := range []string{"-1s", "11m"} {
		if _, err := parse(append([]string{"-settle", bad}, base...), io.Discard); err == nil {
			t.Errorf("-settle %s accepted", bad)
		}
	}
}

func TestSleepEndsWhenInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleep(ctx, time.Minute); err == nil {
		t.Error("sleep ignored a cancelled context")
	}
	if time.Since(start) > time.Second {
		t.Error("sleep waited although the context had ended")
	}
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Errorf("sleep returned %v", err)
	}
}

// TestUDPFlagsAreRead checks the flags for observing a UDP service: the
// transport the port is published for, the capabilities and the network
// kept for the container, and what the setup block records of them.
func TestUDPFlagsAreRead(t *testing.T) {
	args := []string{"-udp", "-cap", "NET_ADMIN", "-network", "lab", "-image", "demo:1", "-name", "demo", "-port", "500", "-family", "ike"}
	c, err := parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !c.udp || c.transport() != "udp" || c.network != "lab" || len(c.caps) != 1 {
		t.Errorf("config = %+v", c)
	}
	if st := newSetup(c); !st.UDP || len(st.Caps) != 1 || st.Caps[0] != "NET_ADMIN" {
		t.Errorf("setup = %+v, want the transport and the capability recorded", st)
	}
	tcp, err := parse([]string{"-image", "demo:1", "-name", "demo", "-port", "80", "-family", "demo"}, io.Discard)
	if err != nil || tcp.transport() != "tcp" || newSetup(tcp).UDP {
		t.Errorf("a TCP observation: transport %q, %v", tcp.transport(), err)
	}
}

// TestAddressNeedsAPinnedImage checks that a service the collector did not
// start itself, over UDP or TCP, is observed only when the image it runs
// from is named with its digest, so the observation can still be cited.
func TestAddressNeedsAPinnedImage(t *testing.T) {
	pinned := "demo:1@sha256:" + strings.Repeat("a", 64)
	for name, good := range map[string][]string{
		"UDP": {"-udp", "-address", "127.0.0.1:69", "-image", pinned, "-port", "69", "-family", "tftp"},
		"TCP": {"-address", "10.0.0.5:102", "-image", pinned, "-port", "102", "-family", "s7"},
	} {
		if _, err := parse(good, io.Discard); err != nil {
			t.Errorf("%s: a pinned image was refused: %v", name, err)
		}
	}
	for name, bad := range map[string][]string{
		"no digest over UDP": {"-udp", "-address", "127.0.0.1:69", "-image", "demo:1", "-port", "69", "-family", "tftp"},
		"no digest over TCP": {"-address", "127.0.0.1:102", "-image", "demo:1", "-port", "102", "-family", "s7"},
	} {
		if _, err := parse(bad, io.Discard); err == nil {
			t.Errorf("%s: -address was accepted", name)
		}
	}
}
