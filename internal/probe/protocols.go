package probe

import (
	"crypto/rand"
	"encoding/binary"
)

// Default ports, each the IANA registration or the product's documented
// default for the protocol the probe speaks.
const (
	portMongoDB   = 27017 // IANA mongodb
	portAMQP      = 5672  // IANA amqp
	portBolt      = 7687  // Neo4j documented Bolt port
	portKafka     = 9092  // Apache Kafka documented broker port
	portZooKeeper = 2181  // ZooKeeper documented client port
	portLDAP      = 389   // IANA ldap
	portDNS       = 53    // IANA domain
	portSMB       = 445   // IANA microsoft-ds (SMB over direct TCP)
)

// userAgentProduct names RaadMap in protocols that carry a client name. It
// is a variable because Version is one (catalogue.go).
var userAgentProduct = "RaadMap/" + Version

// ---------------------------------------------------------------------------
// MongoDB: OP_MSG "hello" then "buildInfo"
// ---------------------------------------------------------------------------

// MongoDB wire protocol and BSON constants
// (https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/,
// https://bsonspec.org/spec.html).
const (
	mongoOpMsg       = 2013
	mongoSectionBody = 0
	mongoAdminDB     = "admin"
	bsonTypeString   = 0x02
	bsonTypeInt32    = 0x10
	bsonTerminator   = 0x00
	mongoHelloID     = 1
	mongoBuildInfoID = 2
)

// mongoDBHello sends the two commands a MongoDB shell sends when it
// connects: "hello" (the connection handshake,
// https://www.mongodb.com/docs/manual/reference/command/hello/) and
// "buildInfo" (https://www.mongodb.com/docs/manual/reference/command/buildInfo/).
// Neither needs authentication and neither changes server state.
var mongoDBHello = Probe{
	ID:      IDMongoDBHello,
	Service: "mongodb",
	Spec:    "MongoDB wire protocol OP_MSG; commands hello and buildInfo",
	Ports:   []int{portMongoDB},
	exchange: func(s *session) []byte {
		if !s.send(mongoCommand(mongoHelloID, "hello")) {
			return nil
		}
		out := s.read()
		if len(out) == 0 || !s.send(mongoCommand(mongoBuildInfoID, "buildInfo")) {
			return out
		}
		return capBytes(append(out, s.read()...))
	},
}

// mongoCommand builds an OP_MSG carrying {<command>: 1, $db: "admin"}.
func mongoCommand(requestID int32, command string) []byte {
	var elems []byte
	elems = append(elems, bsonTypeInt32)
	elems = append(elems, command...)
	elems = append(elems, 0)
	elems = binary.LittleEndian.AppendUint32(elems, 1)
	elems = append(elems, bsonTypeString)
	elems = append(elems, "$db"...)
	elems = append(elems, 0)
	elems = binary.LittleEndian.AppendUint32(elems, uint32(len(mongoAdminDB)+1))
	elems = append(elems, mongoAdminDB...)
	elems = append(elems, 0, bsonTerminator)
	doc := binary.LittleEndian.AppendUint32(nil, uint32(len(elems)+lengthFieldBytes))
	doc = append(doc, elems...)

	body := binary.LittleEndian.AppendUint32(nil, 0) // flagBits
	body = append(body, mongoSectionBody)
	body = append(body, doc...)

	const headerBytes = 16
	msg := binary.LittleEndian.AppendUint32(nil, uint32(headerBytes+len(body)))
	msg = binary.LittleEndian.AppendUint32(msg, uint32(requestID))
	msg = binary.LittleEndian.AppendUint32(msg, 0) // responseTo
	msg = binary.LittleEndian.AppendUint32(msg, mongoOpMsg)
	return append(msg, body...)
}

// ---------------------------------------------------------------------------
// AMQP 0-9-1: protocol header
// ---------------------------------------------------------------------------

// amqpProtocolHeader is the header every AMQP 0-9-1 client sends first
// (AMQP 0-9-1 specification, section 4.2.2).
const amqpProtocolHeader = "AMQP\x00\x00\x09\x01"

// amqpHeader sends the protocol header. The broker answers with
// Connection.Start, whose server-properties table names the product and
// version; RaadMap disconnects before Start-Ok, so no login is attempted.
var amqpHeader = Probe{
	ID:      IDAMQPHeader,
	Service: "amqp",
	Spec:    "AMQP 0-9-1 s4.2.2 (protocol header), https://www.rabbitmq.com/resources/specs/amqp0-9-1.pdf",
	Ports:   []int{portAMQP},
	exchange: func(s *session) []byte {
		if !s.send([]byte(amqpProtocolHeader)) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// Neo4j Bolt: handshake, then HELLO without credentials (Bolt 5.1 and later)
// ---------------------------------------------------------------------------

// Bolt and PackStream constants (https://neo4j.com/docs/bolt/current/bolt/handshake/,
// https://neo4j.com/docs/bolt/current/bolt/message/,
// https://neo4j.com/docs/bolt/current/packstream/).
const (
	boltMagic            = 0x6060B017
	boltVersionBytes     = 4
	boltMajor5           = 5
	boltMinorHelloNoAuth = 1 // from 5.1 HELLO carries no credentials
	boltMinorBoltAgent   = 3 // from 5.3 HELLO must carry bolt_agent
	boltSigHello         = 0x01
	boltSigGoodbye       = 0x02
	packTinyString       = 0x80
	packString8          = 0xD0
	packTinyMap          = 0xA0
	packTinyStruct       = 0xB0
	packTinyMax          = 15
)

// boltProposals are the four version proposals of the handshake, each
// [0, range, minor, major]: 5.4 down to 5.0, 4.4 down to 4.2, 3.0, none.
var boltProposals = [][boltVersionBytes]byte{{0, 4, 4, 5}, {0, 2, 4, 4}, {0, 0, 0, 3}, {0, 0, 0, 0}}

// boltHandshake performs the Bolt version handshake. When the server
// chooses Bolt 5.1 or later, where HELLO no longer carries credentials, it
// sends HELLO with RaadMap's user agent, records the SUCCESS answer (which
// names the server agent) and says GOODBYE. No LOGON is ever sent.
var boltHandshake = Probe{
	ID:      IDBoltHandshake,
	Service: "bolt",
	Spec:    "Neo4j Bolt protocol: handshake, HELLO (5.1+), GOODBYE",
	Ports:   []int{portBolt},
	exchange: func(s *session) []byte {
		req := binary.BigEndian.AppendUint32(nil, boltMagic)
		for _, p := range boltProposals {
			req = append(req, p[:]...)
		}
		if !s.send(req) {
			return nil
		}
		out := s.read()
		if len(out) != boltVersionBytes || out[3] != boltMajor5 || out[2] < boltMinorHelloNoAuth {
			return out
		}
		if s.send(boltHello(out[2] >= boltMinorBoltAgent)) {
			out = append(out, s.read()...)
		}
		s.send(boltChunk([]byte{packTinyStruct, boltSigGoodbye}))
		return capBytes(out)
	},
}

// boltHello builds HELLO {user_agent, [bolt_agent {product}]}.
func boltHello(withAgent bool) []byte {
	entries := 1
	fields := append(packString("user_agent"), packString(userAgentProduct)...)
	if withAgent {
		entries++
		fields = append(fields, packString("bolt_agent")...)
		fields = append(fields, packTinyMap|1)
		fields = append(fields, packString("product")...)
		fields = append(fields, packString(userAgentProduct)...)
	}
	msg := []byte{packTinyStruct | 1, boltSigHello, packTinyMap | byte(entries)}
	return boltChunk(append(msg, fields...))
}

// packString encodes a PackStream string of at most 255 bytes.
func packString(v string) []byte {
	if len(v) <= packTinyMax {
		return append([]byte{packTinyString | byte(len(v))}, v...)
	}
	return append([]byte{packString8, byte(len(v))}, v...)
}

// boltChunk frames one message as a single chunk and the end marker.
func boltChunk(msg []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	out = append(out, msg...)
	return append(out, 0, 0)
}

// ---------------------------------------------------------------------------
// Apache Kafka: ApiVersions request
// ---------------------------------------------------------------------------

// Kafka protocol constants (https://kafka.apache.org/protocol, "ApiVersions API").
const (
	kafkaAPIKeyAPIVersions = 18
	kafkaAPIVersion0       = 0
	// KafkaCorrelationID is echoed by the broker; it spells "TRMP" so the
	// fingerprint can anchor on it. The four letters are an identifier and
	// not a name: they stay as they were when the observations of the
	// database were recorded, so every recorded answer still matches.
	KafkaCorrelationID = 0x54524D50
	kafkaClientID      = "raadmap"
)

// kafkaAPIVersions sends ApiVersions version 0, the request every Kafka
// client sends first to learn which API versions the broker supports.
var kafkaAPIVersions = Probe{
	ID:      IDKafkaAPIVer,
	Service: "kafka",
	Spec:    "https://kafka.apache.org/protocol (ApiVersions request v0)",
	Ports:   []int{portKafka},
	exchange: func(s *session) []byte {
		if !s.send(kafkaAPIVersionsRequest()) {
			return nil
		}
		return s.read()
	},
}

// kafkaAPIVersionsRequest builds the size-prefixed request.
func kafkaAPIVersionsRequest() []byte {
	body := binary.BigEndian.AppendUint16(nil, kafkaAPIKeyAPIVersions)
	body = binary.BigEndian.AppendUint16(body, kafkaAPIVersion0)
	body = binary.BigEndian.AppendUint32(body, KafkaCorrelationID)
	body = binary.BigEndian.AppendUint16(body, uint16(len(kafkaClientID)))
	body = append(body, kafkaClientID...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// ---------------------------------------------------------------------------
// ZooKeeper: "srvr" administrative command
// ---------------------------------------------------------------------------

// zooKeeperSrvr sends "srvr", the read-only four-letter command that
// ZooKeeper enables by default and documents for monitoring
// (https://zookeeper.apache.org/doc/current/zookeeperAdmin.html#sc_4lw).
var zooKeeperSrvr = Probe{
	ID:      IDZooKeeperSrvr,
	Service: "zookeeper",
	Spec:    "https://zookeeper.apache.org/doc/current/zookeeperAdmin.html#sc_4lw (srvr)",
	Ports:   []int{portZooKeeper},
	exchange: func(s *session) []byte {
		if !s.send([]byte("srvr")) {
			return nil
		}
		return s.read()
	},
}

// ---------------------------------------------------------------------------
// LDAP: anonymous read of the root DSE
// ---------------------------------------------------------------------------

// BER tags for the LDAP messages RaadMap sends (RFC 4511 s4 and s5.1).
const (
	berInteger      = 0x02
	berOctetString  = 0x04
	berBoolean      = 0x01
	berEnumerated   = 0x0A
	berSequence     = 0x30
	ldapSearchReq   = 0x63 // [APPLICATION 3], constructed
	ldapUnbindReq   = 0x42 // [APPLICATION 2], primitive NULL
	ldapFilterPres  = 0x87 // [7] present, primitive
	berLongForm1    = 0x81
	berLongForm2    = 0x82
	berShortFormMax = 0x7F
	ldapSearchMsgID = 1
	ldapUnbindMsgID = 2
)

// ldapRootDSE reads the root DSE: a base-scope search of the empty DN for
// all user ("*") and operational ("+", RFC 3673) attributes, which RFC 4512
// section 5.1 makes available to clients before they bind. It then sends
// UnbindRequest. No bind, and so no credential, is ever sent.
var ldapRootDSE = Probe{
	ID:      IDLDAPRootDSE,
	Service: "ldap",
	Spec:    "RFC 4511 s4.5.1 (SearchRequest), RFC 4512 s5.1 (root DSE), RFC 3673 (\"+\")",
	Ports:   []int{portLDAP},
	exchange: func(s *session) []byte {
		if !s.send(ldapRootDSERequest()) {
			return nil
		}
		out := s.read()
		s.send(ber(berSequence, append(ber(berInteger, []byte{ldapUnbindMsgID}), ldapUnbindReq, 0)))
		return out
	},
}

// ldapRootDSERequest builds the SearchRequest message.
func ldapRootDSERequest() []byte {
	attrs := append(ber(berOctetString, []byte("*")), ber(berOctetString, []byte("+"))...)
	return ldapSearchMessage(ldapSearchMsgID, ber(ldapFilterPres, []byte("objectClass")), attrs)
}

// ldapSearchMessage builds an LDAPMessage holding a base-scope
// SearchRequest of the root DSE (the empty DN) with the given filter and
// list of attribute descriptions, each already encoded (RFC 4511 s4.2 and
// s4.5.1). The search follows no alias, sets no limit and asks for values
// as well as types.
func ldapSearchMessage(msgID byte, filter, attrs []byte) []byte {
	var op []byte
	op = append(op, ber(berOctetString, nil)...)      // baseObject ""
	op = append(op, ber(berEnumerated, []byte{0})...) // scope baseObject
	op = append(op, ber(berEnumerated, []byte{0})...) // derefAliases never
	op = append(op, ber(berInteger, []byte{0})...)    // sizeLimit
	op = append(op, ber(berInteger, []byte{0})...)    // timeLimit
	op = append(op, ber(berBoolean, []byte{0})...)    // typesOnly FALSE
	op = append(op, filter...)
	op = append(op, ber(berSequence, attrs)...)
	msg := append(ber(berInteger, []byte{msgID}), ber(ldapSearchReq, op)...)
	return ber(berSequence, msg)
}

// ber encodes one element with a definite length (X.690 s8.1.3).
func ber(tag byte, content []byte) []byte {
	out := []byte{tag}
	switch n := len(content); {
	case n <= berShortFormMax:
		out = append(out, byte(n))
	case n <= 0xFF:
		out = append(out, berLongForm1, byte(n))
	default:
		out = append(out, berLongForm2, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// ---------------------------------------------------------------------------
// DNS over TCP: version.bind CHAOS TXT
// ---------------------------------------------------------------------------

// DNS constants (RFC 1035 s3.2.4, s4.1, s4.2.2).
const (
	// DNSQueryID is the message ID RaadMap uses; it spells "TM" so the
	// fingerprint can anchor on the echoed ID. The two letters are an
	// identifier and not a name: they stay as they were when the
	// observations of the database were recorded, so every recorded answer
	// still matches.
	DNSQueryID   = 0x544D
	dnsTypeTXT   = 16
	dnsClassCH   = 3
	dnsQuestions = 1
)

// dnsVersionBind asks for the TXT record "version.bind" in the CHAOS
// class, the long-standing convention by which a name server reports its
// software (BIND 9 Administrator Reference Manual, option "version";
// described as existing practice in RFC 4892 section 2). The query is sent
// over TCP with the two-byte length prefix of RFC 1035 s4.2.2 and RFC 7766.
var dnsVersionBind = Probe{
	ID:      IDDNSVersionBind,
	Service: "dns",
	Spec:    "RFC 1035 s4.1 and s4.2.2, RFC 7766 (DNS over TCP); version.bind CH TXT per RFC 4892 s2",
	Ports:   []int{portDNS},
	exchange: func(s *session) []byte {
		if !s.send(dnsVersionBindQuery()) {
			return nil
		}
		return s.read()
	},
}

// dnsVersionBindQuery builds the length-prefixed query message.
func dnsVersionBindQuery() []byte {
	msg := dnsVersionBindMessage()
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
}

// dnsVersionBindMessage builds the query message without the length prefix
// of DNS over TCP, which is how it travels in one UDP datagram (RFC 1035
// s4.2.1).
func dnsVersionBindMessage() []byte {
	msg := binary.BigEndian.AppendUint16(nil, DNSQueryID)
	msg = binary.BigEndian.AppendUint16(msg, 0) // standard query, no recursion
	msg = binary.BigEndian.AppendUint16(msg, dnsQuestions)
	msg = append(msg, 0, 0, 0, 0, 0, 0) // ANCOUNT, NSCOUNT, ARCOUNT
	for _, label := range []string{"version", "bind"} {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeTXT)
	return binary.BigEndian.AppendUint16(msg, dnsClassCH)
}

// ---------------------------------------------------------------------------
// SMB2/3: NEGOTIATE
// ---------------------------------------------------------------------------

// SMB2 constants from [MS-SMB2]
// (https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/).
const (
	smbHeaderBytes       = 64
	smbNegotiateFixed    = 36
	smbCommandNegotiate  = 0x0000
	smbCreditRequest     = 1
	smbSigningEnabled    = 0x0001
	smbContextPreauth    = 0x0001
	smbContextEncryption = 0x0002
	smbHashSHA512        = 0x0001
	smbCipherAES128GCM   = 0x0002
	smbCipherAES128CCM   = 0x0001
	smbSaltBytes         = 32
	smbGUIDBytes         = 16
	smbContextAlign      = 8
)

// smbDialects are offered newest last: 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1.
var smbDialects = []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}

// smbNegotiate sends an SMB2 NEGOTIATE request over direct TCP, the first
// message of every SMB2/3 connection ([MS-SMB2] 2.2.3). The answer names the
// chosen dialect and the server's capabilities. RaadMap disconnects
// before SESSION_SETUP, so no authentication is attempted.
var smbNegotiate = Probe{
	ID:      IDSMBNegotiate,
	Service: "smb",
	Spec:    "[MS-SMB2] 2.1 (direct TCP transport), 2.2.1.2 (header), 2.2.3 (NEGOTIATE request)",
	Ports:   []int{portSMB},
	exchange: func(s *session) []byte {
		if !s.send(smbNegotiateRequest()) {
			return nil
		}
		return s.read()
	},
}

// smbNegotiateRequest builds the NEGOTIATE request with the two negotiate
// contexts SMB 3.1.1 requires ([MS-SMB2] 2.2.3.1.1 and 2.2.3.1.2), framed
// with the four-byte direct-TCP header ([MS-SMB2] 2.1).
func smbNegotiateRequest() []byte {
	hdr := []byte{0xFE, 'S', 'M', 'B'}
	hdr = binary.LittleEndian.AppendUint16(hdr, smbHeaderBytes)
	hdr = binary.LittleEndian.AppendUint16(hdr, 0) // CreditCharge
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // Status
	hdr = binary.LittleEndian.AppendUint16(hdr, smbCommandNegotiate)
	hdr = binary.LittleEndian.AppendUint16(hdr, smbCreditRequest)
	hdr = append(hdr, make([]byte, smbHeaderBytes-len(hdr))...) // flags, IDs, signature

	contextOffset := alignUp(smbHeaderBytes+smbNegotiateFixed+2*len(smbDialects), smbContextAlign)
	req := binary.LittleEndian.AppendUint16(nil, smbNegotiateFixed)
	req = binary.LittleEndian.AppendUint16(req, uint16(len(smbDialects)))
	req = binary.LittleEndian.AppendUint16(req, smbSigningEnabled)
	req = binary.LittleEndian.AppendUint16(req, 0) // Reserved
	req = binary.LittleEndian.AppendUint32(req, 0) // Capabilities
	req = append(req, randomBytes(smbGUIDBytes)...)
	req = binary.LittleEndian.AppendUint32(req, uint32(contextOffset))
	req = binary.LittleEndian.AppendUint16(req, 2) // NegotiateContextCount
	req = binary.LittleEndian.AppendUint16(req, 0) // Reserved2
	for _, d := range smbDialects {
		req = binary.LittleEndian.AppendUint16(req, d)
	}
	msg := append(hdr, req...)
	msg = append(msg, make([]byte, contextOffset-len(msg))...)

	preauth := binary.LittleEndian.AppendUint16(nil, 1) // HashAlgorithmCount
	preauth = binary.LittleEndian.AppendUint16(preauth, smbSaltBytes)
	preauth = binary.LittleEndian.AppendUint16(preauth, smbHashSHA512)
	preauth = append(preauth, randomBytes(smbSaltBytes)...)
	msg = append(msg, smbContext(smbContextPreauth, preauth)...)
	msg = append(msg, make([]byte, alignUp(len(msg), smbContextAlign)-len(msg))...)

	enc := binary.LittleEndian.AppendUint16(nil, 2) // CipherCount
	enc = binary.LittleEndian.AppendUint16(enc, smbCipherAES128GCM)
	enc = binary.LittleEndian.AppendUint16(enc, smbCipherAES128CCM)
	msg = append(msg, smbContext(smbContextEncryption, enc)...)

	frame := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
	return append(frame, msg...)
}

// smbContext encodes one negotiate context ([MS-SMB2] 2.2.3.1).
func smbContext(kind uint16, data []byte) []byte {
	out := binary.LittleEndian.AppendUint16(nil, kind)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(data)))
	out = binary.LittleEndian.AppendUint32(out, 0) // Reserved
	return append(out, data...)
}

// alignUp rounds n up to a multiple of align.
func alignUp(n, align int) int {
	return (n + align - 1) / align * align
}

// randomBytes returns n bytes from the system's secure generator, used for
// the client GUID and the pre-authentication salt the protocol asks for.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
