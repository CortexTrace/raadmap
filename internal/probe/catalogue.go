package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// Version is RaadMap's release version, sent in the HTTP User-Agent. The
// value here is what a build from the source tree reports. A release build
// replaces it with the version of its tag through the linker
// (-X github.com/cortextrace/raadmap/internal/probe.Version=...), which can
// set a variable and cannot set a constant; nothing in the program assigns
// to it.
var Version = "0.1.0-dev"

// DefaultUserAgent names RaadMap honestly so a server operator can see who
// connected and why. It is built when the program starts, so that it
// carries the version a release build was given.
var DefaultUserAgent = "RaadMap/" + Version + " (+https://github.com/CortexTrace/raadmap)"

// Well-known ports used as hints. Each matches the IANA registration for
// the protocol the probe speaks.
const (
	portHTTP       = 80
	portRedis      = 6379
	portMemcached  = 11211
	portPostgreSQL = 5432
	portMQTT       = 1883
	portHTTPAlt    = 8080
)

// greeting sends nothing and records what the server says first. Many
// line protocols open this way, for example SSH (RFC 4253 section 4.2),
// SMTP (RFC 5321 section 4.2) and FTP (RFC 959 section 5.4).
//
// There are two cases in which it then speaks, each with what every client
// of the protocol sends next, on the connection already open so that the
// port costs no second connection:
//
//   - to a server that opened with an SSH identification string it replies
//     with RaadMap's own, as RFC 4253 requires, and reads the key
//     exchange initialisation the server sends next (see continueSSH);
//   - to an SMTP, FTP, POP3 or IMAP server it puts the protocol's
//     capability question, then says the protocol's goodbye (see
//     askCapabilities).
var greeting = Probe{
	ID:   IDGreeting,
	Spec: "RFC 4253 s4.2 and s7.1, RFC 5321 s4.2, RFC 959 s5.4 (server speaks first)" + capabilitySpecs(),
	exchange: func(s *session) []byte {
		return s.continueGreeting(s.readFor(s.cfg.GreetingWait))
	},
}

// httpGet asks for the root document, as a browser does (RFC 9110 s9.3.1,
// message syntax RFC 9112).
var httpGet = Probe{
	ID:      IDHTTPGet,
	Service: serviceHTTP,
	Spec:    "RFC 9110 s9.3.1, RFC 9112",
	Ports:   []int{portHTTP, portHTTPAlt},
	exchange: func(s *session) []byte {
		return s.httpGet(rootPath)
	},
}

// rootPath is the request target of the plain HTTP probe.
const rootPath = "/"

// serviceHTTP is the protocol name of every HTTP probe.
const serviceHTTP = "http"

// httpGet sends one GET request for path with RaadMap's honest
// User-Agent and returns the answer (RFC 9110 s9.3.1, RFC 9112 s3).
func (s *session) httpGet(path string) []byte {
	return s.httpRequest(methodGet, path)
}

// httpRequest sends one request with no content for path and returns the
// answer (RFC 9112 s3). It asks the server to close the connection, so the
// answer ends when the server has sent it.
func (s *session) httpRequest(method, path string) []byte {
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		method, path, s.target.HostHeader, s.cfg.UserAgent)
	if !s.send([]byte(req)) {
		return nil
	}
	return s.read()
}

// redisInfo sends the inline command "INFO server", a read-only command
// documented at https://redis.io/docs/latest/commands/info/ and accepted in
// inline form per https://redis.io/docs/latest/develop/reference/protocol-spec/.
var redisInfo = Probe{
	ID:      IDRedisInfo,
	Service: "redis",
	Spec:    "https://redis.io/docs/latest/commands/info/ (inline command form)",
	Ports:   []int{portRedis},
	exchange: func(s *session) []byte {
		if !s.send([]byte("INFO server\r\n")) {
			return nil
		}
		return s.read()
	},
}

// memcachedVersion sends the text-protocol "version" command documented in
// memcached's protocol.txt (https://github.com/memcached/memcached/blob/master/doc/protocol.txt).
var memcachedVersion = Probe{
	ID:      IDMemcachedVer,
	Service: "memcached",
	Spec:    "memcached doc/protocol.txt, command \"version\"",
	Ports:   []int{portMemcached},
	exchange: func(s *session) []byte {
		if !s.send([]byte("version\r\n")) {
			return nil
		}
		return s.read()
	},
}

// IDMemcachedStats is the probe that asks memcached for its general
// statistics.
const IDMemcachedStats = fields.ProbeMemcachedStats

// memcachedStats sends the text-protocol "stats" command with no argument,
// which asks for memcached's general-purpose statistics (protocol.txt,
// "General-purpose statistics"). The answer is a list of "STAT name value"
// lines ended by "END", among them the version, the libevent release and
// the pointer size of the build. The command reads counters and changes
// nothing. It is sent only to port 11211, and only when "version" did not
// already name the port: some servers that speak memcached's protocol
// answer "version" with an error and still state their version here.
var memcachedStats = Probe{
	ID:       IDMemcachedStats,
	Service:  "memcached",
	Spec:     "memcached doc/protocol.txt, command \"stats\" (General-purpose statistics)",
	Ports:    []int{portMemcached},
	HintOnly: true,
	exchange: func(s *session) []byte {
		if !s.send([]byte("stats\r\n")) {
			return nil
		}
		return s.read()
	},
}

// PostgreSQL wire-protocol constants from the PostgreSQL documentation,
// chapter "Frontend/Backend Protocol", section "Message Formats".
const (
	postgresProtocol3 = 196608 // major 3, minor 0
	postgresUser      = "raadmap"
	lengthFieldBytes  = 4
)

// postgresStartup sends a StartupMessage, the first message every client
// sends (https://www.postgresql.org/docs/current/protocol-message-formats.html).
// The server answers with an authentication request or an error; RaadMap
// then disconnects without attempting to authenticate.
var postgresStartup = Probe{
	ID:      IDPostgresStartup,
	Service: "postgresql",
	Spec:    "https://www.postgresql.org/docs/current/protocol-message-formats.html (StartupMessage)",
	Ports:   []int{portPostgreSQL},
	exchange: func(s *session) []byte {
		if !s.send(postgresStartupMessage()) {
			return nil
		}
		return s.read()
	},
}

// postgresStartupMessage builds the StartupMessage bytes.
func postgresStartupMessage() []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, postgresProtocol3)
	for _, kv := range []string{"user", postgresUser, "database", postgresUser, "application_name", "RaadMap"} {
		body = append(body, kv...)
		body = append(body, 0)
	}
	body = append(body, 0)
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(body)+lengthFieldBytes))
	return append(msg, body...)
}

// MQTT 3.1.1 constants (OASIS MQTT Version 3.1.1, sections 2 and 3).
const (
	mqttConnect      = 0x10
	mqttSubscribe    = 0x82
	mqttDisconnect   = 0xE0
	mqttLevel311     = 0x04
	mqttCleanSession = 0x02
	mqttKeepAlive    = 60
	mqttConnAckLen   = 4
	mqttAccepted     = 0x00
	mqttConnAckType  = 0x20
	mqttPacketID     = 1
	// mqttVersionTopic is the broker-information topic that Mosquitto
	// documents in mosquitto(8), section "Broker Status".
	mqttVersionTopic = "$SYS/broker/version"
	mqttClientID     = "raadmap"
)

// mqttConnectProbe connects as an MQTT 3.1.1 client. If the broker accepts
// an anonymous session it subscribes to the read-only broker version topic,
// collects any message, then disconnects cleanly.
var mqttConnectProbe = Probe{
	ID:      IDMQTTConnect,
	Service: "mqtt",
	Spec:    "OASIS MQTT 3.1.1 (CONNECT, SUBSCRIBE, DISCONNECT); mosquitto(8) $SYS topics",
	Ports:   []int{portMQTT},
	exchange: func(s *session) []byte {
		if !s.send(mqttConnectPacket()) {
			return nil
		}
		out := s.read()
		if len(out) < mqttConnAckLen || out[0] != mqttConnAckType || out[3] != mqttAccepted {
			return out
		}
		if s.send(mqttSubscribePacket()) {
			out = append(out, s.read()...)
		}
		s.send([]byte{mqttDisconnect, 0})
		return capBytes(out)
	},
}

// mqttString encodes a UTF-8 string with its two-byte length prefix.
func mqttString(v string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(v))), v...)
}

// mqttPacket prefixes a body with its type byte and remaining length. The
// bodies RaadMap sends are always shorter than 128 bytes, so the length
// fits in one byte.
func mqttPacket(kind byte, body []byte) []byte {
	return append([]byte{kind, byte(len(body))}, body...)
}

// mqttConnectPacket builds a CONNECT with a clean session and no credentials.
func mqttConnectPacket() []byte {
	body := mqttString("MQTT")
	body = append(body, mqttLevel311, mqttCleanSession)
	body = binary.BigEndian.AppendUint16(body, mqttKeepAlive)
	body = append(body, mqttString(mqttClientID)...)
	return mqttPacket(mqttConnect, body)
}

// mqttSubscribePacket subscribes to the version topic at QoS 0.
func mqttSubscribePacket() []byte {
	body := binary.BigEndian.AppendUint16(nil, mqttPacketID)
	body = append(body, mqttString(mqttVersionTopic)...)
	body = append(body, 0)
	return mqttPacket(mqttSubscribe, body)
}

// protocolProbes are the protocol-specific probes, in the order tried when
// no port hint applies. Cheap text and binary openings come before the
// multi-step ones. The S7 probe is last: on a port that is not ISO on TCP
// it sends one request, and it is the only one of the industrial probes
// that runs beyond its own port (see s7Identify).
var protocolProbes = []Probe{
	redisInfo, memcachedVersion, memcachedStats, postgresStartup, mqttConnectProbe,
	mongoDBHello, amqpHeader, boltHandshake, kafkaAPIVersions,
	zooKeeperSrvr, ldapRootDSE, dnsVersionBind, smbNegotiate, smb1Negotiate, netbiosSession,
	rtspOptions, sipOptions,
	rdpNegotiate, kerberosASReq, kpasswd, epmBind, wsmanNTLM,
	mssqlPrelogin, oracleTNS, jdwpHandshake, javaRMI, rpcbindDump,
	modbusDeviceID, cassandraOptions, db2EXCSAT,
	pptpStart, enipListIdentityProbe, s7Identify,
}

// Greeting returns the server-speaks-first probe.
func Greeting() Probe { return greeting }

// HTTPGet returns the HTTP probe.
func HTTPGet() Probe { return httpGet }

// Protocol returns the protocol-specific probes.
func Protocol() []Probe { return append([]Probe(nil), protocolProbes...) }

// HTTPFollowUps returns the HTTP probes for documented, unauthenticated
// version paths. They run only on a port that has already answered GET /
// as HTTP without a specific identification.
func HTTPFollowUps() []Probe { return append([]Probe(nil), httpFollowUps...) }

// IsHTTPFollowUp reports whether id names one of the HTTP follow-up probes.
func IsHTTPFollowUp(id string) bool {
	for _, p := range httpFollowUps {
		if p.ID == id {
			return true
		}
	}
	return false
}

// all lists every probe the database may reference.
func all() []Probe {
	out := []Probe{greeting, httpGet}
	out = append(out, protocolProbes...)
	out = append(out, httpFollowUps...)
	return append(out, detailProbes...)
}

// IDs lists every probe ID the database may reference.
func IDs() []string {
	var ids []string
	for _, p := range all() {
		ids = append(ids, p.ID)
	}
	for _, d := range Datagrams() {
		ids = append(ids, d.ID)
	}
	return ids
}

// ByID returns the probe with the given ID.
func ByID(id string) (Probe, bool) {
	for _, p := range all() {
		if p.ID == id {
			return p, true
		}
	}
	return Probe{}, false
}

// HintsPort reports whether the probe's protocol is usually found on port.
func (p Probe) HintsPort(port int) bool {
	for _, hp := range p.Ports {
		if hp == port {
			return true
		}
	}
	return false
}

// LooksLikeHTTP reports whether an answer starts with an HTTP/1.x status
// line (RFC 9112 s4).
func LooksLikeHTTP(data []byte) bool {
	return bytes.HasPrefix(data, []byte(httpStatusPrefix))
}

// httpStatusPrefix starts every HTTP/1.x status line.
const httpStatusPrefix = "HTTP/1."
