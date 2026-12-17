package output

import (
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// This file builds the reports the tests render: the full one the golden
// files hold, and a small one. Every address is a loopback address and every
// vulnerability identifier is invented (the year 2099), so the files state
// nothing about a real host or a real product.

// Moments the fixtures use, fixed so the golden files never change.
var (
	fixtureStarted  = time.Date(2026, time.December, 15, 7, 20, 0, 0, time.UTC)
	fixtureFinished = fixtureStarted.Add(fixtureElapsed)
)

// fixtureElapsed is how long the fixture scans took.
const fixtureElapsed = 12*time.Second + 340*time.Millisecond

// fullReport exercises every field of Report, Caveat, Host, Neighbour,
// DeviceName, Record, SSHInfo, HTTPInfo, the TLS details, Via, Evidence,
// Vulnerability and RuledOut, every port state and every Reason;
// TestFixtureExercisesEveryField holds it to that.
// It covers an IPv4 address, an IPv6 address and an address that did not
// answer.
func fullReport() Report {
	records := []Record{
		// Out of port order on purpose: the reports sort them.
		fixtureGrafana(), fixtureSSH(), fixtureRedirect(), fixtureGenericHTTP(), fixtureSilent(), fixtureFragile(),
		fixtureExpiredTLS(), fixtureClosed(), fixtureNoAnswer(), fixtureUnreachable(),
		{Host: "ip6-localhost", IP: "::1", Port: 6379, Protocol: ProtocolTCP, State: StateOpen, Service: "redis",
			Product: "Redis", Version: "7.4.11", OS: "Linux", FingerprintID: "redis-info", Reason: ReasonConnected,
			CPE:      []string{"cpe:2.3:a:redis:redis:7.4.11:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
			Evidence: NewEvidence("redis-info", false, []byte("$622\r\n# Server\r\nredis_version:7.4.11\r\n"))},
	}
	return Report{
		Version:      "0.1.0-dev",
		Args:         []string{"raadmap", "-ports", "top1000", "-user-agent", "lab scan", "localhost", "::1", "127.0.0.2"},
		Started:      fixtureStarted,
		Finished:     fixtureFinished,
		Records:      records,
		Scan:         ScanConnect,
		ScannedPorts: fixturePorts(),
		Plan:         "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		Stylesheet:   "raadmap.xsl",
		Notes: []string{
			"vulnerabilities were matched on this machine against the local index built 2026-12-14; nothing about a target was sent anywhere.",
			fixtureNotice,
		},
		SourceNotices: []string{fixtureNotice},
		// Every kind of caveat: rows of the neighbour table were passed
		// over, a sweep could not read it, and the search for IPv6 devices
		// could not either.
		Caveats: []Caveat{
			NeighbourTablePartial(2), NeighbourTableUnread(fixtureTableFailure), IPv6SearchTableUnread(fixtureTableFailure),
		},
		Stats: Stats{
			Hosts: 3, Ports: 1000, Open: 8, Closed: 1990, Filtered: 1002, Elapsed: fixtureElapsed,
			HostDetails: []Host{
				{IP: "127.0.0.1", Name: "localhost", ReverseNames: []string{"localhost", "loopback.test"}, Up: true,
					LatencyMS: 0.42, Open: 7, Closed: 991, Filtered: 2, OS: []string{"Debian", "Linux"},
					OSCPE: []string{"cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}},
				{IP: "::1", Name: "ip6-localhost", Up: true, LatencyMS: 120.5, Open: 1, Closed: 999, OS: []string{"Linux"},
					Neighbour: fixtureNeighbour(),
					// The wait for a port adapted to this address.
					Wait: &AnswerWait{SmoothedMS: 118.25, VarianceMS: 9.5, TimeoutMS: 156.25, Samples: 1000},
					// The address showed the signs of a honeypot.
					Honeypot: &Honeypot{Confidence: ConfidenceHigh, Score: 0.86, Programs: []string{"Cowrie"}, Reasons: []string{
						"port 2222 answers as Cowrie does by default",
						"the SSH server on port 2222 offers 2 algorithm(s) the release it names could not offer",
					}}},
				// The scan was stopped before it was done with this address.
				{IP: "127.0.0.2", Filtered: 1000, Unfinished: true},
			},
		},
	}
}

// fixtureNotice stands for the notice a source of vulnerability data asks a
// report that shows its data to carry. It is a closing note like any other,
// and the HTML report sets it apart.
const fixtureNotice = "The invented records of this example come from no public source and are endorsed by none."

// fixtureTableFailure is the reason the full report gives for a neighbour
// table that could not be read, in the form an operating system words one.
const fixtureTableFailure = "netlink: operation not permitted"

// fixturePorts is the list of ports the full report says were scanned: a
// thousand of them, the low numbers and the four high ports the fixture
// services listen on.
func fixturePorts() []int {
	return append(firstPorts(996), 3000, 5000, 6379, 8443)
}

// smallPorts is the list of ports the small report says were scanned: a
// hundred of them.
func smallPorts() []int {
	return append(firstPorts(98), 443, 3000)
}

// firstPorts returns the ports 1 to n.
func firstPorts(n int) []int {
	ports := make([]int, n)
	for i := range ports {
		ports[i] = i + 1
	}
	return ports
}

// fixtureSSH is an SSH server that states its distribution and offers
// post-quantum key exchange. Six vulnerabilities matched it by version and
// the limit for one port left four listed, so the readable report, the JSON
// lines and the XML show what a cut looks like. The two known to be
// exploited are listed first, one of them under a condition the scan left
// open; the highest-scored of the rest is client-side, so the report lists
// it last. One more record is published under a condition the scan left open
// and is not known to be exploited, so it is left out and only counted.
func fixtureSSH() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 22, Protocol: ProtocolTCP, State: StateOpen, Service: "ssh",
		Product: "OpenSSH", Version: "9.6p1", OS: "Linux", Info: "Debian-4; protocol 2.0", FingerprintID: "openssh-banner",
		Reason: ReasonConnected,
		SSH: &SSHInfo{
			Protocol: "2.0", Software: "OpenSSH_9.6p1", Comment: "Debian-4", Distribution: "Debian", PackageRevision: "4",
			KeyExchange: []string{"sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "curve25519-sha256",
				"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"},
			HostKeys:    []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
			Ciphers:     []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"},
			MACs:        []string{"umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512"},
			Compression: []string{"none", "zlib@openssh.com"},
		},
		CPE: []string{"cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
		// In reporting order (MoreUrgent): the two known to be exploited,
		// one of them published under a condition the scan left open, then
		// the unscoped one, then the client-side one.
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-2099-0001", Severity: "critical", Score: 9.8, KnownExploited: true, Likelihood: 0.942,
				Match: MatchVersion, Published: "2099-01-02",
				Summary: "Invented example: a fault in the sign-in path lets a remote client run code before it signs in."},
			{ID: "CVE-2099-0006", Severity: "high", Score: 8.1, KnownExploited: true, Likelihood: 0.61,
				Match: MatchVersion, Published: "2099-06-07",
				Condition: `applies only to the edition or build "fips", which this scan did not establish`,
				Summary:   "Invented example: the build made for one certification skips a check."},
			{ID: "CVE-2099-0002", Severity: "medium", Score: 5.9, Likelihood: 0.0123, Match: MatchVersion,
				Published: "2099-02-03", Summary: "Invented example: the server accepts a weakened handshake."},
			{ID: "CVE-2099-0004", Severity: "critical", Score: 9.9, Likelihood: 0.004, Match: MatchVersion, Scope: ScopeClient,
				Published: "2099-04-05", Summary: "Invented example: the client program trusts a file name a server sends."},
		},
		VulnerabilitiesMatched: 6, VulnerabilitiesScoped: 2, Conditional: 1,
		Evidence: NewEvidence("greeting", false, []byte("SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n")),
	}
}

// fixtureRedirect is a plain web server that redirects to HTTPS and states no
// version.
func fixtureRedirect() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "nginx", FingerprintID: "nginx-server-header-no-version", Reason: ReasonConnected,
		HTTP:     &HTTPInfo{Status: 301, Server: "nginx", Location: "https://localhost/", ContentType: "text/html"},
		CPE:      []string{"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"},
		Evidence: NewEvidence("http-get", false, []byte("HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\n\r\n")),
	}
}

// fixtureGrafana is an application behind a front server, inside TLS with a
// post-quantum key exchange. The port names two products, so each of its
// vulnerabilities says which it is for: a confirmed one for the application
// and one for the front server that needs a module. One more record for the
// front server is known to be exploited and published for another family of
// operating system than the address's SSH server states, so the scan ruled
// it out: it is listed apart, with what ruled it out, and no count of
// matches holds it. A second record was ruled out the same way and is not
// known to be exploited, so it is counted with the first and listed nowhere.
func fixtureGrafana() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 443, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "Grafana", Version: "11.4.0", FingerprintID: "grafana-api-health", Reason: ReasonConnected,
		Via: &Via{Product: "nginx", Version: "1.27.5", FingerprintID: "nginx-server-header"},
		TLS: &tlsinfo.Info{
			Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", KeyExchange: "X25519MLKEM768", ALPN: "h2",
			JARM: "3fd3fd00000000000043d43d00043d32c43d8acf7f98719049050401317871",
			Certificate: &tlsinfo.Certificate{
				Subject: "CN=localhost", Issuer: "CN=Lab Test CA,O=Lab", DNSNames: []string{"localhost", "*.localhost"},
				KeyType: "ECDSA", KeyBits: 256,
				NotBefore: time.Date(2026, time.October, 25, 12, 15, 55, 0, time.UTC),
				NotAfter:  time.Date(2028, time.October, 24, 12, 15, 55, 0, time.UTC),
			},
		},
		HTTP: &HTTPInfo{
			Status: 200, Title: "Grafana", Server: "nginx/1.27.5", PoweredBy: "Express", ContentType: "text/html; charset=UTF-8",
			Generator: "Grafana v11.4.0", Methods: []string{"GET", "HEAD", "OPTIONS"},
			Headers: map[string]string{
				"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
				"X-Content-Type-Options":    "nosniff",
				"Content-Security-Policy":   "default-src 'self'",
			},
		},
		CPE: []string{"cpe:2.3:a:grafana:grafana:11.4.0:*:*:*:*:*:*:*", "cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*",
			"cpe:2.3:a:f5:nginx_open_source:1.27.5:*:*:*:*:*:*:*"},
		// In reporting order: the unscoped one, then the one that needs a
		// module.
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-2099-0003", Severity: "high", Score: 7.5, Likelihood: 0.31, Match: "probe", Confirmed: true,
				Product: "Grafana", Published: "2099-03-04", Summary: "Invented example: the health endpoint discloses its configuration."},
			{ID: "CVE-2099-0005", Severity: "high", Score: 8.2, Match: MatchVersion, Product: "nginx",
				Scope: ModuleScope([]string{"ngx_http_mp4_module"}), Published: "2099-05-06",
				Summary: "Invented example: a media module reads past the end of a crafted file."},
		},
		VulnerabilitiesMatched: 2, VulnerabilitiesScoped: 1,
		RuledOut: []RuledOut{
			{ID: "CVE-2099-0007", Severity: "high", Score: 8.8, KnownExploited: true, Likelihood: 0.87, Product: "nginx",
				Scope: ModuleScope([]string{"ngx_http_dav_module"}), Published: "2099-07-08",
				Summary:   "Invented example: a file-sharing module follows a crafted path on one operating system.",
				Condition: "applies only on Windows", RuledOutBy: "port 22 of this address states Linux and Debian"},
		},
		RuledOutTotal: 2, RuledOutKnownExploited: 1,
		Evidence: NewEvidence("http-get-api-health", true, []byte("HTTP/1.1 200 OK\r\n\r\n{\"version\":\"11.4.0\"}")),
	}
}

// fixtureGenericHTTP is a web application only the generic HTTP entry
// matched, so its answers are kept for describing it to the database. Two
// follow-up probes drew the same answer, which the text report quotes once.
// The framework it names has a backslash in its name, so the golden files
// show how each format writes one.
func fixtureGenericHTTP() Record {
	page := "HTTP/1.1 200 OK\r\nX-Powered-By: Lab\\Shop\r\nContent-Type: text/html\r\n\r\n<!doctype html>\n<html>\n<head>\n" +
		"<title>Lab shop</title>\n</head>\n<body>\n" + strings.Repeat("<p>An item for sale in the lab shop.</p>\n", 6)
	get := NewEvidence("http-get", false, []byte(page))
	notFound := []byte("HTTP/1.1 404 Not Found\r\n\r\n")
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 3000, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "HTTP server", FingerprintID: "http-generic", Reason: ReasonConnected,
		HTTP:     &HTTPInfo{Status: 200, Title: "Lab shop", PoweredBy: `Lab\Shop`, ContentType: "text/html"},
		Evidence: get,
		Answers: []Evidence{
			*get,
			*NewEvidence("http-get-version", false, notFound),
			*NewEvidence("http-get-api-health", false, notFound),
		},
	}
}

// fixtureSilent is an open port that answered nothing recognisable before the
// port budget ran out; only its port number suggests a service.
func fixtureSilent() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 5000, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown,
		ServiceGuess: "upnp", StoppedOnBudget: true, Reason: ReasonConnected,
		Answers: []Evidence{*NewEvidence("greeting", false, append([]byte{0x00, 0x1b, '[', '2', 'J', 0xff}, "hello"...))},
	}
}

// fixtureFragile is an open Modbus port that said nothing to its own
// protocol's request and, being a port industrial controllers use, was sent
// no probe written for another protocol.
func fixtureFragile() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 502, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown,
		ServiceGuess: "mbap", KeptToOwnProtocol: true, Reason: ReasonConnected,
	}
}

// fixtureExpiredTLS is a port where only the TLS handshake succeeded, with an
// expired self-signed certificate and no post-quantum key exchange.
func fixtureExpiredTLS() Record {
	return Record{
		Host: "localhost", IP: "127.0.0.1", Port: 8443, Protocol: ProtocolTCP, State: StateOpen, Service: "tls",
		Reason: ReasonConnected,
		TLS: &tlsinfo.Info{
			Version: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "X25519",
			Certificate: &tlsinfo.Certificate{
				Subject: "CN=old.test", Issuer: "CN=old.test", KeyType: "RSA", KeyBits: 2048,
				NotBefore: time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:  time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
				Expired:   true, SelfSigned: true,
			},
		},
	}
}

// fixtureClosed is a listed port that refused the connection.
func fixtureClosed() Record {
	return Record{Host: "localhost", IP: "127.0.0.1", Port: 23, Protocol: ProtocolTCP, State: StateClosed,
		Service: ServiceUnknown, ServiceGuess: "telnet", Reason: ReasonRefused}
}

// fixtureNoAnswer is a listed port that gave no answer.
func fixtureNoAnswer() Record {
	return Record{Host: "localhost", IP: "127.0.0.1", Port: 25, Protocol: ProtocolTCP, State: StateFiltered,
		Service: ServiceUnknown, ServiceGuess: "smtp", Reason: ReasonNoAnswer}
}

// fixtureUnreachable is a listed port the network reported unreachable.
func fixtureUnreachable() Record {
	return Record{Host: "localhost", IP: "127.0.0.1", Port: 111, Protocol: ProtocolTCP, State: StateFiltered,
		Service: ServiceUnknown, Reason: ReasonUnreachable}
}

// smallReport is a short report for the tests that render a report many
// times over, such as the fuzz tests: one address, an SSH server, a web
// application inside TLS and a service nothing specific matched. No page of
// the documentation is rendered from it; the documentation's examples are
// runs of the program (cmd/raadmap, TestDocumentedExamplesAreRuns).
func smallReport() Report {
	ssh := fixtureSSH()
	ssh.Host = "127.0.0.1"
	web := fixtureGrafana()
	web.Host = "127.0.0.1"
	shop := fixtureGenericHTTP()
	shop.Host = "127.0.0.1"
	return Report{
		Version:      "0.1.0-dev",
		Args:         []string{"raadmap", "-ports", "top100", "127.0.0.1"},
		Started:      fixtureStarted,
		Finished:     fixtureFinished,
		Records:      []Record{ssh, web, shop},
		ScannedPorts: smallPorts(),
		Stats: Stats{
			Hosts: 1, Ports: 100, Open: 3, Closed: 97, Elapsed: fixtureElapsed,
			HostDetails: []Host{{IP: "127.0.0.1", ReverseNames: []string{"localhost"}, Up: true, LatencyMS: 0.42,
				Open: 3, Closed: 97, OS: []string{"Debian", "Linux"},
				OSCPE: []string{"cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"}}},
		},
	}
}
