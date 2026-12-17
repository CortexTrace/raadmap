# The fingerprint database

RaadMap identifies a service by sending it a probe and matching the answer
against its own fingerprint database. The database lives in `db/`, one YAML
file per service family, and is compiled into the binary. Every entry
records where its knowledge came from; the test suite refuses an entry that
does not.

Identification is only the first part of a record. Once the protocol is
known RaadMap also reports what the service states about itself beyond
its product and version: an SSH server's algorithms, a web server's
headers, title and methods, the sign-in a database asks for. That is
described under [What a record states beyond product and
version](#what-a-record-states-beyond-product-and-version).

## Layout

| Path | What it holds |
|---|---|
| `db/<family>.yaml` | The fingerprints for one service family (`redis.yaml`, `nginx.yaml`) |
| `db/cpe.yaml` | Not a family: the table of product identifiers ([VULNERABILITIES.md](VULNERABILITIES.md), "Adding a product") |
| `db/components.yaml` | Not a family: the table of each product's programs and modules ([VULNERABILITIES.md](VULNERABILITIES.md), "Listing a product's parts") |
| `db/observations/*.yaml` | The collector's record of what each observed build actually said. A record is kept as it was received and never edited. Those made while the project was called TraceMap therefore still show that name where an answer repeats it: in the host names the observed containers were given (`mail.tracemap.test`, `dc=tracemap,dc=test`) and where a service repeats what the probes then sent (a role, a client name). A fingerprint's `source` that quotes a recorded answer quotes it as recorded, former name included (the greeting in `db/postfix.yaml`). No fingerprint matches on those words |
| `db/converted-*.yaml` | Families converted from permissively licensed collections ([Converted fingerprints](#converted-fingerprints)) |
| `db/cpe-converted.yaml` | Not a family: the product identifiers of the converted families |
| `db/testdata/converted-examples.yaml` | The example texts every converted entry is checked against |
| `db/db.go` | Embeds the YAML files and loads them |
| `db/db_test.go`, `db/observations_test.go` | Schema and source checks, and the replay of every observation |
| `db/honeypot_observations_test.go` | The check that each observed honeypot signature matches the recorded answers of the program it was observed in |
| `internal/probe/` | The probes, and the parsers for SSH (`sshmsg`) and HTTP (`httpmsg`) answers |
| `internal/probe/registered*.go` | The registry of the service expected on a port, used for the guess an unidentified port carries |
| `internal/probe/fields/` | The readers of the parts of non-web answers (a banner, an SSH software field, a MySQL version) |
| `tools/observe/` | The collector, and under `recipes/` the configurations and minimal applications some observations need |
| `tools/convert/` | The converter of the collections `THIRD_PARTY.md` lists |

The recorded answers in `db/observations/` are short network replies captured from
programs run on our own machines, kept so that the tests can check that each is still
recognised, and none of those programs' code is in RaadMap.

## Schema

A family file:

```yaml
family: nginx                 # must equal the file name without .yaml
observed:                     # the builds this family's observed entries came from
  - image: nginx:1.27-alpine@sha256:...
    version: nginx 1.27.5     # what the product itself reported
    date: "2026-12-14"
    notes: optional
fingerprints:
  - id: nginx-server-header   # unique across the whole database
    service: http             # protocol reported in the output
    probe: http-get           # probe whose answer this entry matches
    match: '(?im)^Server: nginx/([0-9][0-9.]*)\r?$'
    product: nginx            # may use capture groups
    version: $1               # capture-group template, or omitted
    os: $2                    # optional; only what the service itself states
    generic: false            # optional; see "Order of matching"
    part: title               # optional; match one part of an HTTP answer
    layer: application        # optional; the entry names an application
    details:                  # optional; further statements for the record
      - match: '"auth_required":true'
        text: sign-in required
        otherwise: no sign-in required
    source:                   # required
      kind: observed
      image: nginx:1.27-alpine@sha256:...
      detail: free text
```

### Fields

- **`id`**: lower case with hyphens, unique in the database.
- **`service`**: the protocol, for example `http`, `ssh`, `redis`, `mqtt`.
- **`probe`**: one of the probe IDs below.
- **`match`**: a Go regular expression (RE2 syntax: no back-references or
  look-around). It runs over the answer one byte per character: every byte
  is read as the character with the same number (ISO 8859-1), so `\xNN`
  matches the byte NN, `.` matches exactly one byte and `.{4}` skips a
  four-byte length field, whatever the bytes are. Write binary bytes as
  `\xNN`, non-ASCII text as its UTF-8 bytes (`é` is `\xc3\xa9`), and use
  `(?s)` when `.` must cross line ends. Single-quote the value in YAML so
  backslashes reach the regex unchanged.
- **`product`**, **`version`**, **`os`**: literal text or templates with
  `$1`, `${1}` or `${name}`. The test suite checks that every referenced
  group exists. A captured value is reported as the bytes the service
  sent (UTF-8 text stays UTF-8), trimmed to printable characters and 80
  runes, because the answer is untrusted. Keep literal template text
  ASCII.
- **`generic`**: a protocol-level entry (for example any HTTP status line)
  that is used only when no specific entry matches.
- **`part`**: applies `match` to one part of an HTTP answer instead of the
  whole of it, so an application behind an anonymous web server can be
  named from what it shows. The parts are `title` (the text of the page's
  title element), `generator` (the content of its generator meta element)
  and `header:<Name>` (each value of that response header in turn, for
  example `header:X-Jenkins`). A part is read the way a report shows it:
  character references decoded, white space folded, comments ignored. It
  is allowed only on a probe that speaks HTTP, or RTSP or SIP, whose
  answers share HTTP's format.

  The answers of other protocols have parts of their own, each one field
  the service states, read by `internal/probe/fields`. An entry for one of
  them can be anchored at the start and end of the field:

  | Part | The field | Probes |
  |---|---|---|
  | `banner` | The first line of a greeting with its reply code (`220 `, `+OK `, `* OK ` and an IMAP response code) taken off | `greeting` |
  | `ssh-software` | What follows `SSH-2.0-` in the identification string: the software version and the comment | `greeting` |
  | `telnet-text` | A telnet server's first answer with its option negotiation taken out | `greeting` |
  | `mysql-version` | The server version a MySQL or MariaDB handshake states | `greeting` |
  | `mysql-error` | The message of the error a MySQL server sends instead of its handshake | `greeting` |
  | `snmp-sysdescr` | The agent's `sysDescr.0` | `udp-snmp-v2c-get`, `udp-snmp-v1-get` |
  | `snmp-system` | The agent's `sysObjectID.0` in dotted form, a space and its `sysDescr.0` | `udp-snmp-v2c-get`, `udp-snmp-v1-get` |
  | `dns-txt` | The text of the TXT record a name server returns for `version.bind` | `dns-version-bind`, `udp-dns-version-bind` |
  | `x509-subject`, `x509-issuer` | The subject or the issuer of the certificate a TLS server presents, as a distinguished name (`CN=...,O=...,C=GB`) | `tls-certificate` |
  | `hassh-server` | The server HASSH of an SSH server: the MD5 digest, in lower-case hex, of the key exchange methods and the encryption, integrity and compression algorithms it offers for data it sends, each list joined by commas and the four by semicolons. It names the SSH library and its settings | `ssh-kexinit` |
  | `decoded` | A binary answer decoded into `key=value` lines, one fact to a line, each key starting with the protocol's name: `mssql_version=15.0.2000`, `ntlm_dns_domain=lab.example`, `kerberos_realm=LAB.EXAMPLE`, `ad_domain_level=...`. A key appears only when the answer states it, so an entry anchors on a line with `(?m)^key=...$` | The probes of the domain services, databases, Java services and devices in the table below that answer in binary: `rdp-negotiate`, `smb-ntlm`, `smb1-negotiate`, `kerberos-as-req`, `kpasswd`, `msrpc-epm`, `http-wsman-ntlm`, `ldap-rootdse`, `mssql-prelogin`, `oracle-tns`, `jdwp-handshake`, `java-rmi`, `rpcbind-dump`, `modbus-device-id`, `cassandra-options`, `db2-excsat`, `pptp-start-control`, `s7-identify`, `enip-list-identity`, `udp-ipmi-auth-caps`, `udp-openvpn-reset`, `udp-kerberos-as-req`, `udp-kpasswd`, `udp-ldap-ping` (the `ad_` keys of the Netlogon answer: `ad_forest`, `ad_domain`, `ad_dc_name`, `ad_dc_site`, `ad_dc_roles`), `udp-ldap-rootdse`; `memcached-stats`, whose text answer is reduced to the statistics that describe the build (`memcached_version=1.6.46`, `memcached_libevent=...`, `memcached_pointer_size=64`, `memcached_limit_maxbytes=...`), leaving out the counters and times that change from one asking to the next |
- **`layer`**: leave it out for an entry that names server software, or
  set `application` for one that names the application the server
  carries (a shop, a wiki, a monitoring console). One answer can name
  both, the server in its `Server` header and the application in its page
  title; the application is then reported as the product and the server
  is kept beside it (see [Order of matching](#order-of-matching)).
- **`details`**: up to eight further patterns. Each is applied to the
  whole answer the entry matched; where `match` is found, `text` (a
  template over that pattern's capture groups) is added to the record's
  extra information, and where it is not found, `otherwise` is added if
  the detail has one. `otherwise` is literal text, for a fact an answer
  states by leaving something out. Each statement is bounded like a
  version, and the whole is bounded to 200 characters. Use details for
  what the service says about its own configuration: the sign-in it asks
  for, whether it offers TLS, the cluster it belongs to. A detail with
  `on_part: true` reads the part its entry matched instead of the whole
  answer.
- **`honeypot`**, **`weight`**: set both to make the entry a honeypot
  signature instead of an identification ([Honeypot
  signatures](#honeypot-signatures)). `honeypot` names the program whose
  default answer the entry matches, and `weight`, above 0 and at most 1,
  is what one match lends to the assessment that the host is a honeypot.

### Probes

Every probe is the opening an ordinary client of that protocol sends. None
sends a credential, and none changes data on the server.

| ID | What RaadMap sends | Specification |
|---|---|---|
| `greeting` | Nothing; it records what the server says first (SSH, SMTP, FTP, POP3, IMAP, MySQL, NATS, VNC). In two cases it then sends what every client of the protocol sends next, on the same connection: to an SSH server its own identification string, to read the key exchange message (see `ssh-kexinit`); to a mail or file transfer server the protocol's capability question and then its goodbye (see below) | RFC 4253 s4.2 and s7.1, RFC 5321 s4.2, RFC 959 s5.4, and the documents below |
| `http-get` | `GET / HTTP/1.1` with a `User-Agent` naming RaadMap | RFC 9110 s9.3.1, RFC 9112 |
| `redis-info` | The inline command `INFO server` | redis.io INFO command docs |
| `memcached-version` | The text command `version` | memcached `doc/protocol.txt` |
| `memcached-stats` | On port 11211 only, and only when `memcached-version` did not name the port: the text command `stats`, which reads the general-purpose statistics (the version, the libevent release, the pointer size, the memory limit) and changes nothing | memcached `doc/protocol.txt`, "General-purpose statistics" |
| `postgres-startup` | A protocol 3.0 StartupMessage; RaadMap disconnects at the authentication request | PostgreSQL protocol message formats |
| `mqtt-connect` | MQTT 3.1.1 CONNECT; if accepted, SUBSCRIBE to `$SYS/broker/version`, then DISCONNECT | OASIS MQTT 3.1.1; mosquitto(8) |
| `mongodb-hello` | OP_MSG `hello`, then OP_MSG `buildInfo`, both on `admin` | MongoDB wire protocol; `hello` and `buildInfo` command reference |
| `amqp-header` | The AMQP 0-9-1 protocol header; RaadMap disconnects at Connection.Start | AMQP 0-9-1 s4.2.2 |
| `bolt-handshake` | The Bolt handshake; on Bolt 5.1 or later, HELLO with RaadMap's user agent and no credentials, then GOODBYE | Neo4j Bolt protocol (handshake, HELLO, GOODBYE), PackStream |
| `kafka-apiversions` | ApiVersions request version 0 | Kafka protocol guide, ApiVersions API |
| `zookeeper-srvr` | The four-letter command `srvr` | ZooKeeper Administrator's Guide, "The Four Letter Words" |
| `ldap-rootdse` | A base-scope SearchRequest for the root DSE asking for `*` and `+`, then UnbindRequest; no bind | RFC 4511 s4.5.1, RFC 4512 s5.1, RFC 3673 |
| `dns-version-bind` | A TCP DNS query for `version.bind` TXT in class CH | RFC 1035 s4.1 and s4.2.2, RFC 7766; RFC 4892 s2 |
| `smb-negotiate` | An SMB2 NEGOTIATE offering dialects 2.0.2 to 3.1.1; RaadMap disconnects before SESSION_SETUP | [MS-SMB2] 2.1, 2.2.1.2, 2.2.3 |
| `http-get-version` | `GET /version` | etcd upgrade guides; Docker Engine API |
| `http-get-api-health` | `GET /api/health` | Grafana HTTP API, Health API |
| `http-get-api-version` | `GET /api/version` | Traefik API reference |
| `http-get-api-v1-version` | `GET /api/v1/version` | Gitea API (Swagger operation getVersion) |
| `http-get-vault-health` | `GET /v1/sys/health` | Vault API, `/sys/health` |
| `http-get-consul-version` | `GET /v1/agent/version` | Consul agent API, "Retrieve version information" (ACL: none) |
| `http-get-v2` | `GET /v2/` | OCI Distribution Specification, end-1 (the check that a server is a registry) |
| `http-get-juice-shop-version` | `GET /rest/admin/application-version`, only once Juice Shop is named | The route in the project's own source (MIT) |
| `http-get-prometheus-buildinfo` | `GET /api/v1/status/buildinfo`, only once Prometheus is named | Prometheus HTTP API, "Build Information" |
| `http-get-portainer-status` | `GET /api/system/status`, only once Portainer is named | Portainer API, operation systemStatus (access policy: public) |
| `ssh-kexinit` | RaadMap's own identification string, `SSH-2.0-RaadMap_<version>`; it reads the server's key exchange initialisation message and closes. No key exchange message is ever sent, so no keys are agreed and no sign-in is reached | RFC 4253 s4.2 and s7.1 |
| `http-options` | `OPTIONS / HTTP/1.1` | RFC 9110 s9.3.7 and s10.2.1 |
| `http-get-redirect` | One `GET` for the place `GET /` redirected to, only when it is on the same host, port and scheme | RFC 9110 s15.4 and s10.2.2; RFC 6454 s4 |
| `http-error-page` | Nothing: see below | RFC 9110 s15.5 and s15.6 |
| `rtsp-options` | `OPTIONS rtsp://<host>/ RTSP/1.0`, the first request of every RTSP client; no stream is opened | RFC 2326 s10.1, RFC 7826 s13.1 |
| `sip-options` | A SIP `OPTIONS` request that names RaadMap under `raadmap.invalid`; no call is placed | RFC 3261 s11 and s8.1.1 |
| `tls-certificate` | Nothing: the leaf certificate of a TLS handshake, recorded under this name in DER form | RFC 8446 s4.4.2 |
| `tls-jarm` | Nothing: the JARM fingerprint of a TLS server (see [TLS](#tls)), recorded under this name as its 62 characters | The JARM method (THIRD_PARTY.md) |
| `rdp-negotiate` | An X.224 connection request asking for TLS and the network-level sign-in; when the server agrees, a TLS session and the first message of that sign-in, an NTLM NEGOTIATE that carries no user and no password. The server's NTLM CHALLENGE names the computer, its domain and the build of Windows, and RaadMap closes there | [MS-RDPBCGR] 2.2.1.1 and 2.2.1.2; [MS-CSSP] 2.2.1; [MS-NLMP] 2.2.1.1 |
| `smb1-negotiate` | On port 445 only, after `smb-negotiate`: the SMB1 NEGOTIATE request offering `NT LM 0.12`, for a server that speaks SMB1 alone; RaadMap disconnects at the answer | [MS-CIFS] 2.1.1.2, 2.2.3.1 and 2.2.4.52.1 |
| `netbios-session` | On port 139 only: a NetBIOS session request to the name `*SMBSERVER`; when the server grants the session, the SMB2 NEGOTIATE in it and, when that is answered in SMB2, the SESSION_SETUP of `smb-ntlm` with no user and no password. RaadMap closes at the server's NTLM CHALLENGE, before any sign-in. An entry matches the whole answer; the detail stage then reads its NEGOTIATE response and its challenge with the entries for `smb-negotiate` and `smb-ntlm`, so port 139 is reported with the same dialect, signing and names as port 445 | RFC 1002 s4.3.2 to s4.3.4 and s4.3.6; RFC 1001 s14.1; [MS-SMB2] 2.2.3 and 2.2.5; RFC 4178 s4.2.1; [MS-NLMP] 2.2.1.1 |
| `smb-ntlm` | A detail probe, sent only to a port `smb-negotiate` has shown to be SMB: NEGOTIATE, then a SESSION_SETUP carrying an NTLM NEGOTIATE with no user and no password. The server's CHALLENGE names the computer, its domain and its build, and RaadMap closes before any sign-in | [MS-SMB2] 2.2.3 and 2.2.5; RFC 4178 s4.2.1; [MS-NLMP] 2.2.1.1 |
| `kerberos-as-req` | On port 88 only: an AS-REQ for the user `raadmap` in the realm `RAADMAP.INVALID`. A key distribution centre answers with a KRB-ERROR that shows the service; no ticket is issued | RFC 4120 s5.4.1, s5.9.1 and s7.2.2 |
| `kpasswd` | On port 464 only: a password-change request whose two parts are empty, so it carries no ticket, no user and no password. The server answers with an error reply that names its realm; nothing is changed | RFC 3244 s2 and s3; RFC 4120 s7.2.2 |
| `msrpc-epm` | On port 135 only: a DCE/RPC bind to the endpoint mapper interface. The server's bind acknowledgement shows the service; no call is made | C706 s12.6.4.3 and s12.6.4.4; [MS-RPCE] 2.2.1.2.3 |
| `http-wsman-ntlm` | On ports 5985 and 5986 only: `POST /wsman` with an NTLM NEGOTIATE in its `Authorization` header and no body. The server's NTLM CHALLENGE names the computer, its domain and its build; no command is run | [MS-WSMV] 2.2.9.1; RFC 4559 s4; [MS-NLMP] 2.2.1.1 |
| `mssql-prelogin` | A TDS PRELOGIN message, the first message of every client; the answer states the server's version, and RaadMap closes before any sign-in | [MS-TDS] 2.2.6.5 and 2.2.3.1 |
| `oracle-tns` | A TNS Connect for a service name that does not exist. The listener refuses it, and its refusal carries the listener's version number | Oracle Net TNS Connect and Refuse packets (no public specification; the layout is that of every client) |
| `jdwp-handshake` | The fourteen bytes `JDWP-Handshake`, which a Java debug agent echoes, then the command that asks the virtual machine its version; nothing else is asked | Java Debug Wire Protocol: Handshake, and VirtualMachine.Version (command set 1, command 1) |
| `java-rmi` | The RMI stream header and the stream protocol; a registry or other RMI server acknowledges with the address it saw, and RaadMap closes | Java RMI specification s10.2.1 and s10.2.2 |
| `rpcbind-dump` | On port 111 only: the port mapper's DUMP call with no credential, which lists the programs registered with it | RFC 5531 s9; RFC 1833 s3 |
| `modbus-device-id` | On port 502 only: Read Device Identification for the basic objects (vendor, product code, revision); a device that does not implement it answers with an exception, which still shows the service. Nothing is written | Modbus Application Protocol v1.1b3 s6.21 and s7; Modbus Messaging on TCP/IP s3.1.3 |
| `cassandra-options` | A CQL OPTIONS frame; the server answers with the versions it supports, before any sign-in | CQL binary protocol v4 s2 and s4.1.3 |
| `db2-excsat` | On port 50000 only: the DRDA EXCSAT message every client opens with; the server's reply shows the service | Open Group DRDA Volume 3, EXCSAT and EXCSATRD |
| `pptp-start-control` | On port 1723 only: a Start-Control-Connection-Request naming RaadMap. The server's reply states its protocol version, host name, vendor and firmware revision; when it accepted, RaadMap closes the control connection with a Stop-Control-Connection-Request. No call is placed and no tunnel is set up | RFC 2637 s1.4, s2.1, s2.2 and s2.3 |
| `s7-identify` | First on port 102, last on any other port nothing has identified (at full depth, on every open port that is not fragile): an ISO transport connection request (22 bytes). Only when the device confirms it, the S7 communication set-up; only when that is acknowledged, a read of the component identification list; only when that read is answered, a read of the module identification list. Both reads are of the system status list, the diagnostic data every S7 CPU keeps; nothing is written, started, stopped, uploaded or downloaded, and no password is sent | RFC 1006 s5 and s6; ITU-T X.224 s13.3, s13.4 and s13.7; S7 set-up and user data as Apache PLC4X's protocol description lays them out; Siemens "System Software for S7-300/400 System and Standard Functions", s34.5 and s34.10 |
| `enip-list-identity` | On port 44818 only: the encapsulation command ListIdentity, which a device answers with its identity object (vendor, device type, product code, revision, serial number, product name) before any session; no session is registered and no CIP request is sent | ODVA CIP Networks Library Volume 2, Chapter 2 (s2-3, s2-4.2, Tables 2-4.3 and 2-4.4) |

A probe whose row says **on port N only** is sent only to the ports its
protocol is registered for, never to every port that is still unknown:
its request means something to that one service alone, and a port that
carries the service elsewhere is reached by the other probes first. The
Kerberos, password-change, endpoint mapper, WinRM, port mapper, Modbus,
DB2, SMB1, NetBIOS session, PPTP and EtherNet/IP probes are of that kind.

The S7 probe is the exception among the industrial probes. A Siemens
controller listens on 102, but an S7 stack can be found elsewhere (a
honeypot that may not bind a port below 1024 is one), and only a port
that confirms the 22-byte ISO transport connection request is ever sent
anything more. It is therefore also tried on ports nothing has
identified, last of all the probes, so on a port that stays silent the
per-port budget (`--port-budget`) is usually spent before it is reached;
`--port-budget 0` lets it run there. Ports 102 and 44818 are fragile
ports ([RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)): only the greeting wait
and their own probe reach them.

**Requests to UDP ports** (`-sU`) are in the same table of IDs, each
beginning with `udp-`. A UDP port is sent the request written for its
number, in one datagram, and the answer that shows the port open is the
answer a fingerprint is matched against
([REFERENCE.md](REFERENCE.md), "UDP scanning").

| ID | Port | What RaadMap sends | Specification |
|---|---|---|---|
| `udp-dns-version-bind` | 53, and off-port (below) | The DNS query for `version.bind` TXT in class CH, without the length prefix of DNS over TCP | RFC 1035 s4.1 and s4.2.1; RFC 4892 s2 |
| `udp-tftp-read` | 69 | A read request for a file that cannot exist; the server answers with an error packet, from a port of its own choosing | RFC 1350 s4 and s5 |
| `udp-ntp-client` | 123 | A client request, version 4, with the present time as its transmit timestamp | RFC 5905 s7.3 |
| `udp-nbns-node-status` | 137 | A node status request for the wildcard name | RFC 1002 s4.2.17; RFC 1001 s14.1 |
| `udp-snmp-v2c-get` | 161 | An SNMPv2c GetRequest for `sysDescr.0` and `sysObjectID.0` with the community `public` | RFC 1901 s3; RFC 3416 s4.2.1; RFC 3418 s2 |
| `udp-snmp-v3-discovery` | 161, and off-port (below) | The SNMPv3 message that learns the engine ID of an agent: no user, no authentication | RFC 3412 s6; RFC 3414 s4; RFC 5343 s3 |
| `udp-snmp-v1-get` | 161 | The same read as SNMPv1 | RFC 1157 s4 |
| `udp-ike-sa-init` | 500 | An IKEv2 IKE_SA_INIT request with one proposal; no second message is ever sent | RFC 7296 s3.1 to s3.4 and s3.9 |
| `udp-ike-sa-init-nat-t` | 4500 | The same message behind the four zero octets port 4500 requires | RFC 7296 s3.1 |
| `udp-ssdp-search` | 1900 | A search for `upnp:rootdevice`, sent to the device and not to the multicast group | UPnP Device Architecture 2.0 s1.3.2 |
| `udp-stun-binding` | 3478, and off-port (below) | A Binding request with no attributes | RFC 8489 s5 and s7 |
| `udp-mdns-services` | 5353 | The question for `_services._dns-sd._udp.local`, sent to the responder alone | RFC 6762 s5.5 and s6.7; RFC 6763 s9 |
| `udp-sip-options` | 5060 | The SIP `OPTIONS` request above in one datagram, with the `rport` parameter so the answer comes back to the port it was sent from | RFC 3261 s11 and s18.1.1; RFC 3581 |
| `udp-ipmi-auth-caps` | 623 | Get Channel Authentication Capabilities over RMCP, which a baseboard management controller answers before any session | IPMI v2.0 s13.1.1, s13.6 and s22.13 |
| `udp-openvpn-reset` | 1194 | A client hard reset, the first packet of every OpenVPN client; the server answers with its own reset and RaadMap goes no further | OpenVPN control channel, P_CONTROL_HARD_RESET_CLIENT_V2 |
| `udp-kerberos-as-req` | 88 | The AS-REQ of `kerberos-as-req` in one datagram, without the length TCP puts before it. The key distribution centre answers with a KRB-ERROR; no ticket is issued | RFC 4120 s5.4.1, s5.9.1 and s7.2.1 |
| `udp-ldap-ping` | 389 | The LDAP ping: a search of the root DSE for the attribute `Netlogon` whose filter names only the answer format wanted (`NtVer`), so it names no domain, host or account. A domain controller answers with the forest, domain, its own names, its site and the roles it holds | [MS-ADTS] 6.3.3, 6.3.1.1 and 6.3.1.9; RFC 4511 s4.5.1 |
| `udp-ldap-rootdse` | 389 | The root DSE read of `ldap-rootdse` in one datagram, asking for the identifying attributes by name (the naming contexts, the host name, the vendor, the functional levels, the capabilities) so that the answer fits one datagram; no bind | RFC 4511 s4.5.1; RFC 4512 s5.1; [MS-ADTS] 6.3.3 |
| `udp-kpasswd` | 464 | The empty password-change request of `kpasswd` in one datagram, without the record mark of TCP; the server's error reply names its realm and nothing is changed | RFC 3244 s2 and s3 |
| `udp-memcached-version` | 11211 | The command `version` behind memcached's UDP frame header | memcached `doc/protocol.txt`, "UDP protocol" |
| `udp-empty` | every other port | A datagram with nothing in it | RFC 768 |

**Off-port requests.** When services are identified, a UDP port with no
request of its own that stays silent to the empty datagram, or answers only
that, is then asked with three of the requests above, one at a time and in
this order: `udp-snmp-v3-discovery`, `udp-dns-version-bind` and
`udp-stun-binding` (`probe.OffPortDatagrams`). Each speaks a protocol that is
often found away from its registered port, carries no credential, and draws
an answer no other protocol gives. Once one draws an answer that a
fingerprint of its protocol matches, the port is sent the other requests of
that protocol (an SNMP agent then the two community reads) and nothing else.
A fragile UDP port (`probe.FragileUDP`, listed in
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)) is never asked this way unless
`--probe-fragile-ports` is given, and a host with more than 25 silent UDP
ports is not asked at all, since a filter is the likelier cause. Because a
service that answers anything (the echo service sends every datagram back)
is asked as well, no fingerprint may match a copy of a RaadMap request: a
test sends every UDP request back as its own answer and fails on a match.

No fingerprint is written for `udp-empty`: an answer to an empty datagram
is kept and shown, and the service stays unknown. A fingerprint for a UDP
service names one of the other IDs as its `probe`, and its ID ends in
`-udp` by convention.

The `http-get-*` probes from `http-get-version` to
`http-get-portainer-status` are **HTTP follow-ups**: each asks for a path
the product documents as an unauthenticated status or version endpoint.
They run only on a port that has answered `GET /` with an HTTP status line
while the identification still has no version, and they stop at the first
match that has one. The last three are **confirming** follow-ups: the
address each asks for belongs to one application, so it is sent only to a
port whose answers have already named that application, and never to any
other web server. Conversely, once an application is named, the only
follow-ups sent are the ones the database holds for that application. A
scan of OWASP Juice Shop therefore makes three HTTP requests in all:
`GET /`, its version address and `OPTIONS /`.

`ssh-kexinit`, `http-options` and `http-get-redirect` are **detail
probes**. They are sent once the protocol is known, to learn what the
service states beyond its product and version, and their answers are
matched against the database like any other (Express, for one, is named
from its answer to `OPTIONS`). The SSH question is normally asked on the
connection the greeting arrived on, so an SSH port costs one probe
connection; `ssh-kexinit` as a probe of its own is used only for an SSH
server found inside TLS.

**Capability questions.** A mail or file transfer protocol defines one
command a client sends straight after the greeting to learn what the
server supports. Every ordinary client sends it, none needs a sign-in, and
none changes anything on the server. RaadMap asks it on the connection
the greeting arrived on and then says the protocol's goodbye, so the port
costs no extra connection:

| Greeting | Question | Goodbye | Specification |
|---|---|---|---|
| SMTP: `220` on a line that names SMTP or ESMTP, or on port 25, 465 or 587 | `EHLO raadmap.invalid` | `QUIT` | RFC 5321 s4.1.1.1 and s4.1.1.10 |
| FTP: `220` that is not SMTP, on a line that names FTP, or on port 21 or 990 | `FEAT` | `QUIT` | RFC 2389 s3, RFC 959 s4.1.1 |
| POP3: `+OK` | `CAPA` | `QUIT` | RFC 2449 s5, RFC 1939 s4 |
| IMAP: `* OK` with no capability list in it | `TM1 CAPABILITY` | `TM2 LOGOUT` | RFC 3501 s6.1.1 and s6.1.3 |

`raadmap.invalid` names RaadMap honestly under the top-level domain
RFC 2606 reserves for names that never resolve. A `220` line that names
neither protocol, on a port registered to neither, is left alone: SMTP and
FTP share the code and RaadMap does not guess. Nor does it speak into a
greeting that is still arriving: a server may send `220-` lines and hold
the final `220 ` line back for seconds to see which clients talk out of
turn (Postfix's postscreen does), so the question is asked only once the
greeting is whole. The reply is appended to
the greeting under the `greeting` probe's name; greeting entries are
anchored at the start of the answer, so they match as before, and their
details read the reply's lines. The questions are in
`internal/probe/capabilities.go`. They are on by default; a scan run with
`--no-capability-questions` records each greeting as it arrived and sends
nothing on its connection, and the details that read the reply are then
not reported.

**`http-error-page`** is a probe name no request carries. An entry written
for it is tried on the answer to every HTTP probe whose status is an error
(4xx or 5xx): the page the server software writes itself when it has
nothing at the path asked for. That page often names the software when
every header is silent (Tomcat's ends with its version; Express's has a
fixed shape), and it reads the same whichever path drew it. So a server
that serves an application at `/` is still named, from the page it writes
when a follow-up asks for a path it does not have. The same text under a
success status is the site's own content and is not matched.

When the TLS handshake succeeds, RaadMap reports the TLS details itself
and runs **every** later probe inside a fresh TLS session: the greeting,
the protocol probes, `GET /` and the follow-ups. So Redis, IMAP, LDAP or
any other protocol behind TLS is identified the same way as in plain text,
with `over_tls` set on the evidence. The probe definitions are in
`internal/probe/` (`catalogue.go`, `protocols.go`, `httppaths.go`,
`detail.go`).

### Order of matching

For each open port RaadMap waits for a greeting, then tries the protocol
probes registered for that port number, then a TLS handshake. If TLS
succeeds, the rest runs inside TLS; otherwise in plain text: the hinted
probes (inside TLS only), `GET /`, the page `GET /` redirected to, the
HTTP follow-ups (hinted ones first), then the remaining protocol probes.
It stops at the first match; a match without a version lets the HTTP
follow-ups run before it stops. The detail probes come last. The scanner's
per-port budget (`--port-budget` in [REFERENCE.md](REFERENCE.md)) may end the sequence early;
the greeting and every probe hinted for the port always run.

Within one answer, entries are tried in three groups: `layer: application`
entries, then the other specific entries, then `generic: true` entries.
Inside a group they are tried in file-name order and then in the order
they appear in the file. Put a narrower entry above a broader one in the
same file (for example Valkey above Redis, because Valkey also reports a
`redis_version`, and MariaDB above MySQL).

Between answers the better match is kept: any match beats none, a specific
match beats a generic one, an application beats the server that carries
it, and for the same product a match with a version beats one without,
and then one that names the operating system beats one that does not (an
SNMP agent named first by its engine ID and then by a system description
that states Linux is reported with Linux). Otherwise the earlier match
stands.

**The server in front.** A record keeps the front server under `via`, with
its version when it states one, in two cases:

- one answer names both: an application entry matches (say, on the page
  title) and a server entry matches too (say, on the `Server` header).
  Jenkins is reported as the product with `via` Jetty 12.0.16; Juice Shop
  behind a reverse proxy is reported with `via` nginx;
- an HTTP follow-up names an application with its version, and the match
  it replaces came from `GET /` and named a different product without a
  version (a reverse proxy in front of Grafana, for example).

A product-only entry matched on `GET /` can therefore also be read as "the
server in front".

## What a record states beyond product and version

Everything below is read from answers to the probes above; nothing here
signs in, and nothing is asked that an ordinary client would not ask.
Every value comes from an untrusted service. Each is bounded as it is read
(`internal/probe/safetext`): white space is folded, every value and every
list has a fixed bound, and a value that was cut ends in `...`. Every
other character, a control character, a terminal escape sequence, a format
character such as a bidirectional override or a byte that is not UTF-8, is
kept as the service sent it, and each output format writes it as a visible
escape
([OUTPUT.md, section 1](OUTPUT.md#1-text-from-a-service-is-untrusted)).
So a report shows that a service sent such a character, and where, and a
reader of the JSON lines gets the value back.

### SSH (`ssh` in the record)

Parsed in `internal/probe/sshmsg`.

| Field | Read from |
|---|---|
| `protocol`, `software`, `comment` | The identification string, `SSH-protoversion-softwareversion SP comments` (RFC 4253 s4.2) |
| `distribution`, `package_revision` | The comment, when it has the form a distribution's build was observed to use: `Debian-2+deb12u10`, `Ubuntu-3ubuntu13.20`. A comment that starts with no observed distribution name is reported as the comment only |
| `key_exchange`, `host_keys`, `ciphers`, `macs`, `compression` | The name-lists of SSH_MSG_KEXINIT (RFC 4253 s7.1), in the server's order of preference. The two directions of a list are merged; a name that is not visible US-ASCII is dropped, and a list is cut at 64 names |

The record's `info` is the comment and the protocol version, for example
`Debian-4; protocol 2.0`. The `os` comes from the database entry: `Debian
12` or `Debian 13` when a stable update's revision carries `+deb12u` or
`+deb13u`, `Debian` or `Ubuntu` otherwise.

OpenSSH 9.8 and later count connections that end without a sign-in
against the client's address (`PerSourcePenalties`) and, past a threshold,
answer that address with `Not allowed at this time` instead of an
identification string. One scan makes two connections to an SSH port (the
port check and the greeting) and stays far below the threshold; repeated
scans from one address can cross it, and the database then reports OpenSSH
with the extra information that it is refusing the address.

### HTTP (`http` in the record)

Parsed in `internal/probe/httpmsg`, which reads a status line, header
fields and a body with chunked transfer coding removed, tolerates an
answer that was cut short, and never trusts a length the server states.

| Field | Read from |
|---|---|
| `status` | The status code of the answer to `GET /` |
| `title` | The page's first title element (120 characters at most). When `GET /` redirects within the port, the title of the page it leads to |
| `server`, `powered_by`, `content_type` | The `Server`, `X-Powered-By` and `Content-Type` headers, as sent |
| `generator` | The page's generator meta element, which many content management systems use to name themselves and their version |
| `location` | Where a redirect points. It is reported whatever it names, but followed only when it stays on the host, port and scheme being scanned: RaadMap scans the targets it was given and nothing else |
| `methods` | The `Allow` header of the answer to `OPTIONS /`, or the methods the answer allows to other origins when it has no `Allow` (16 at most) |
| `headers` | The headers that say how the server protects its users or what stands behind it, when sent: `Strict-Transport-Security`, `Content-Security-Policy` and its report-only form, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Feature-Policy`, the `Cross-Origin-*` policies, `Access-Control-Allow-Origin`, `X-XSS-Protection`, `WWW-Authenticate`, `Proxy-Authenticate`, `Via`, `Alt-Svc`, `X-Generator`, `X-AspNet-Version`, `X-AspNetMvc-Version` (200 characters each) |
| `headers["Set-Cookie"]` | Each cookie's name and its `Secure`, `HttpOnly` and `SameSite` attributes, for example `sid (HttpOnly; SameSite=Lax)`. A cookie's value may be a session secret and is never reported |

### TLS

Beside the details of the handshake that identifies the port, RaadMap
makes one more handshake that offers HTTP/2 and HTTP/1.1 through ALPN
(RFC 7301) and reports the protocol the server selects as `tls.alpn`. It
is a handshake of its own, closed as soon as it ends, because the offer
changes how a server behaves afterwards: one that selects HTTP/2 would not
understand the HTTP/1.1 probes.

Every port that completes a TLS handshake also gets a **JARM**
fingerprint: RaadMap sends ten TLS client hellos that differ in version,
cipher list and order and extensions, reads the server hello each draws,
and sums up the ten choices in 62 characters, reported as `tls.jarm`.
Servers built from the same TLS software and settings choose the same way,
so the fingerprint groups them; an entry written for the `tls-jarm` probe
names the software from it. Each of the ten connections ends at the server
hello: no key is agreed and nothing is sent inside the session.

### Extra information (`info`)

The `details` of the matching entry, joined with `; `. What the database
reads today:

| Service | Statements |
|---|---|
| MySQL, MariaDB | `protocol 10`; `TLS offered` or `TLS not offered` (the CLIENT_SSL capability flag); `authentication plugin <name>` |
| PostgreSQL | The sign-in asked for (`asks for SCRAM-SHA-256 sign-in`, an MD5-hashed or a clear-text password); `asks for no password (trust authentication)`; the reason the server gives when it refuses |
| Redis, Valkey | `answers INFO without a password` or `password required`; `mode <mode>`; `host <kernel and architecture>` |
| NATS | `sign-in required` or `no sign-in required`; `TLS required`; `JetStream on`; `cluster <name>`; `built with Go <version>` |
| RabbitMQ (AMQP) | `runs on Erlang/OTP <release>`; `cluster <name>`; `sign-in mechanisms <list>` |
| SMB | `message signing required` or `message signing not required` (SecurityMode, [MS-SMB2] 2.2.4) |
| Elasticsearch | `answers without sign-in` or `sign-in required`; `cluster <name>`; `Lucene <version>` |
| HashiCorp Vault | `sealed` or `unsealed`; `not initialised`; `standby node`; `cluster <name>` |
| HashiCorp Consul | `default ACL policy <policy>` |
| etcd | `cluster version <version>` |
| Apache ZooKeeper | `mode <mode>`; `four-letter commands answered without sign-in` |
| IMAP | `STARTTLS offered`; `plain-text sign-in refused until TLS` (LOGINDISABLED); `offers sign-in with <mechanism>`, from the greeting or from the reply to CAPABILITY |
| SMTP | `host name <domain>`, the domain the server gives for itself; from the reply to EHLO: `STARTTLS offered`, `sign-in mechanisms <list>`, `message size limit <bytes> bytes`, `VRFY offered` |
| FTP | From the reply to FEAT: `TLS offered (AUTH TLS)`; `features <list>` |
| POP3 | From the reply to CAPA: `STLS offered`; `sign-in mechanisms <list>`; `USER and PASS sign-in offered` |
| Container image registry | `registry API v2 answers without sign-in`, or `asks for sign-in (<scheme>)` |
| Prometheus | `built with Go <version>` |
| Jenkins | `sign-in required` |
| MinIO | `S3 API; unsigned requests refused` |
| Express | Which of its default answers named it, and that Connect writes the same not-found page |

Where a statement has two sides, both were checked: against two
observations where a service could be run both ways (MySQL offers TLS and
MariaDB's image does not; NATS with and without a token; a registry open
and closed), and otherwise against a recorded answer with the one field
changed to the other value its specification gives (`expectedVariants` in
`db/observations_test.go`).

### A port nothing identified

When a port answers but no specific entry matches (the service is
`unknown`, or only a generic entry such as "HTTP server" matched), the
record keeps every probe's answer under `answers`, in the order received:
at most 20 answers, each quoted like evidence and cut at 256 bytes. They
are what a maintainer needs to write the missing entry, and what an
operator needs to recognise the service by eye.

A record whose service is `unknown` also carries `service_guess`: the
service the port number is registered or documented for. It is a guess
from the number alone and is never given for a service that was
identified. The registry behind it is RaadMap's own, built from two
public sources and nothing else:

- the IANA Service Name and Transport Protocol Port Number Registry
  (RFC 6335), which IANA and the IETF dedicate to the public domain
  (CC0 1.0, https://www.iana.org/help/licensing-terms). The TCP
  assignments are embedded as `internal/probe/registered_iana_tcp.tsv`,
  generated from the registry's own CSV file by
  `internal/probe/registered_gen.go` (run it as its header describes to
  refresh the data). Where a port has several names the generator keeps
  the first whose assignment cites an RFC, and otherwise the first listed;
- the defaults products' own documentation states, in
  `internal/probe/registered_vendor.go`, each with the document it was
  read from. A vendor default wins over the IANA name for the same port
  (9200 is `elasticsearch`, though IANA registers it to something few
  still run). A port that several unrelated products share by habit
  (3000, 5000, 8000, 9000) is left to its IANA registration.

No other scanner's port table was read or used.

## Source rules

Read the clean-room rule in [CONTRIBUTING.md](../CONTRIBUTING.md) first; it is
binding. Every entry has a `source` with one of four kinds:

| Kind | Required field | Use it when |
|---|---|---|
| `observed` | `image`: `repository:tag@sha256:<digest>` | You ran the service yourself and recorded its answer with the collector |
| `rfc` | `rfc`: the RFC number | The pattern follows directly from an IETF RFC |
| `vendor-docs` | `url`: an `https` link | The product's own manual, or a standards body's published specification (for example OASIS for MQTT) |
| `third-party` | `entry`: the entry's name in `THIRD_PARTY.md` | It comes from a permissively licensed fingerprint collection whose licence is recorded in `THIRD_PARTY.md` |

Never write a fingerprint from Nmap's data or from the probe or signature
files of any tool whose licence is not permissive, from a page that quotes
them, or from memory of them. When another tool names a service RaadMap
missed, that tells you what to observe next, not how to match it.

### Converted fingerprints

The `db/converted-*.yaml` families are converted from the permissively
licensed collections [THIRD_PARTY.md](../THIRD_PARTY.md) lists, by
`tools/convert`, at the commit pinned in it; they are never edited by
hand. Each converted entry cites its row of `THIRD_PARTY.md` as a
`third-party` source and names the source file and pattern in `detail`.
The converter keeps an entry only when its pattern runs in Go's regular
expression syntax and RaadMap's own matcher finds it, through the same
part of the same probe's answer a scan reads, in every example text its
source gives, with the version the example expects
(`internal/fingerprint/sample` builds those answers). An entry its source
rates below 0.5 certain is left out, since RaadMap reports a name without
a certainty and would state the source's guess as a fact. A honeypot
signature, or a set of a honeypot program's default ports, is left out
when the collection took its value from the program's own files (its
source, its shipped configuration or its templates) rather than recording
it from the program running: many honeypot programs are under licences
that are not permissive, and RaadMap records their answers by running them
instead ([Honeypot signatures](#honeypot-signatures)). The converter
decides this from each row's own note, never from a list of rows. Both
collections are collections of the defaults of honeypot programs, so a row
that names a program is left out unless its note says the value was
recorded from a running program ("measured", "captured", "observed"); a
row that names no program, such as a pattern for a greeting that names a
honeypot, is kept. The JSON collection's note is the row's `note` field;
the Python collection's is the comments its module attaches to the value
and to the tables above it. A product RaadMap's
own database already names keeps the own name, and the product
identifiers the collections give for the rest are in
`db/cpe-converted.yaml`, read beside `db/cpe.yaml`. The examples are kept
in `db/testdata/converted-examples.yaml`, and `db/converted_test.go` runs
them again against the database as compiled.

RaadMap's own entries always come first. Every own specific entry is tried
before every converted one, and every own generic entry before every
converted generic one, so where both match one answer the own entry wins;
and across the answers of one port a converted match never replaces an own
one, and gives way to an own one that comes later.

To convert again, check out each collection at its pinned commit and run,
from the top of the repository:

```sh
go run ./tools/convert -xml <checkout>/xml -ssh <checkout> -templates <checkout> \
    -honeypot-json <checkout> -honeypot-py <checkout> -out db
```

Every collection must be named, because the converted files are removed
and written afresh from all of them together. The converter refuses a
checkout at any other commit, and prints what it read, what it converted
and every entry it left out with the reason.

### Honeypot signatures

An entry with `honeypot` and `weight` set is a **honeypot signature**: the
default answer of a known honeypot program, such as the SSH greeting it
sends unless its owner changes it, or the `hassh-server` digest of its SSH
library. A signature never identifies a service and is never reported as a
port's product; the honeypot assessment reads it
([HONEYPOTS.md](HONEYPOTS.md)), and the port keeps the identification its
other entries give. The signatures converted from the collections
THIRD_PARTY.md lists are in `db/converted-honeypots.yaml`; where two
collections state the same default, the entry keeps the lower weight. A
program's default is converted only when a collection recorded it from the
program running ([Converted fingerprints](#converted-fingerprints)): at the
pinned commits that leaves the algorithm digest of Cowrie's SSH library,
the two answers of Dionaea the detection templates match, and a pattern
for a greeting that names a honeypot, which is no program's default.
Every other default of a honeypot program is in `db/honeypots.yaml`,
recorded by running the program's published image on an isolated test
network and scanning it; each entry names the image by its digest and says
what was observed. The converter still writes the default ports a
collection recorded into `internal/honeypot/converted_ports.go`, and the
ports RaadMap saw each program listen on are in
`internal/honeypot/observed_ports.go`, with the image they were seen in.
The answers each observed signature was written from are kept in
`db/observations/` like any other observation, and
`db/honeypot_observations_test.go` requires every observed signature to
match them.

Weigh a signature by how often a real service sends the same answer: a
greeting a current release of a real product also sends weighs 0.2 or
less, a greeting only an out-of-support release ever sent about 0.45, and
a value no real service sends 0.6 or more. Only a value that names the
honeypot itself weighs 0.8 or more, the weight at which one match alone
reports the host.

`db/db_test.go` loads the whole database and fails on any entry with a
missing or malformed source, a regex that does not compile, a template that
names a missing group, an unknown probe, part or layer, an unknown field, a
duplicate ID or a family name that differs from its file.
`db/observations_test.go` holds three tables:

- `expected`: every stored observation is replayed through the matcher,
  answer by answer in the order received, and must reach the product,
  version and operating system listed. An edit that breaks a proven entry
  fails the build, and an observation with no expectation fails it too;
- `expectedAnswers`: single answers, with the entry that must match and
  the extra information its details must produce. Add a line for every
  entry the overall result does not show (one that matches a later
  answer) and for every detail;
- `expectedVariants`: a recorded answer with one part changed, for the
  side of a detail no observed build sent.

## Adding a fingerprint with the collector

The collector, `tools/observe`, starts an image in a throwaway container
named `raadmap-fp-<name>`, publishes the service port on `127.0.0.1` only
(on an ephemeral port), waits until the service answers, runs every
RaadMap probe against it, and writes an observation file. It removes the
container when it finishes, including after an error or Ctrl-C. It never
pulls an image unless you pass `-pull`, and it refuses to observe an image
that has no registry digest (a local build cannot be cited).

1. Choose a small official image and tag, and run the collector:

   ```sh
   go run ./tools/observe \
     -image memcached:1.6-alpine -name memcached-16 -port 11211 \
     -family memcached -version-cmd "memcached -V" \
     -out db/observations/memcached-1.6-alpine.yaml
   ```

   Useful flags: `-env KEY=VALUE` (repeatable), `-mount HOST:CONTAINER`
   (read-only, repeatable, for example a test certificate), `-ready 180s`
   for slow starts, `-settle 75s` for an application that serves a
   starting-up page before its real one (Jenkins does for about a minute),
   `-keep 4096` to keep more of each answer when a page's title lies far
   into it, `-pull` to fetch a missing image, `-platform linux/amd64` for
   an image published for one architecture only. Anything after the flags
   is the container command. `-version-cmd` runs inside the container to
   record the version the product reports about itself, which is the
   ground truth the fingerprint is checked against. An image with no
   shell cannot run it; note in the family file where the version was
   read from instead (for example the application's own version address).

   The observation's `setup` block records the port, the platform, the
   container command, the names (never the values) of the environment
   variables and the container paths of the mounts, so the observation can
   be repeated. A throwaway password therefore belongs in `-env`, never in
   the container command. The collector masks every private, shared or
   link-local IPv4 address in an answer with zeros of the same length
   (services such as NATS quote the container network's addresses), so no
   observation file names an address other than loopback.

   **Services without an official image.** Where a product has no official
   image, or needs a configuration or an application to answer at all, the
   collector starts an official base image (for example `alpine:3.20` or
   `node:20-slim`, pinned by digest) and installs the product at start
   with the distribution's package manager or a pinned `pip` or `npm`
   version, in the container command. The observation cites the base
   image's digest and records the command, and `version-cmd` records the
   package version installed. The configurations and minimal applications
   these services need live in `tools/observe/recipes/<product>/` and are
   mounted read-only. This keeps every observation reproducible without
   building and storing a local image.

   **UDP services.** `-udp` observes a UDP service: the collector
   publishes the port for UDP and sends the requests written for it
   (`-port` is the service's own port, which chooses them).

   ```sh
   go run ./tools/observe -udp \
     -image memcached:1.6-alpine -name memcached-udp -port 11211 \
     -family memcached -version-cmd "memcached -V" \
     -out db/observations/memcached-1.6-alpine-udp.yaml -- memcached -U 11211
   ```

   Two more flags serve UDP services. `-cap NAME` (repeatable) gives the
   container a Linux capability a daemon needs, for example `NET_ADMIN`
   for an IKE daemon; the observation records it. `-network NAME` attaches
   the container to a Docker network of your own as well; the service is
   still observed through its loopback port. One service cannot be
   observed through a published port at all: a TFTP server answers from a
   port of its own choosing, and the answer never comes back through the
   published one. For that case start the service yourself on a Docker
   network of your own, run the collector in a container on the same
   network, and pass `-address ADDRESS:PORT` with the image as you
   started it, pinned by its digest, the command after the flags and
   `-version` for the product's own version line. The collector then
   starts nothing and records what the service at that address answers.
   `-address` works without `-udp` as well, for a TCP service that must
   not reach any other network: start it on a Docker network created with
   `--internal`, which publishes no port and has no route out, run the
   collector's Linux build in a container on the same network, and pass
   `-address` with `-port` set to the port that chooses the probes. The
   Samba observations of port 139 and the honeypot observations of PPTP,
   S7 and EtherNet/IP were taken this way; where a program needed
   packages, they were installed beforehand in a container on Docker's
   default network. An observation taken so may quote the service's
   address in binary form (an EtherNet/IP device states its own); the
   masking described above covers addresses written as text only, so use
   a documentation or private test range for that network.

   A distribution's OpenSSH build is observed this way: the base image of
   the release, with `openssh-server` installed and started in the
   container command.

   ```sh
   go run ./tools/observe \
     -image debian:trixie-slim -name openssh-debian-13 -port 22 \
     -family openssh -ready 240s \
     -version-cmd "dpkg-query -W openssh-server" \
     -out db/observations/openssh-debian-13.yaml -- \
     sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server >/dev/null && mkdir -p /run/sshd && ssh-keygen -A && exec /usr/sbin/sshd -D -e -o PerSourcePenalties=no'
   ```

   `-o PerSourcePenalties=no` is for OpenSSH 9.8 or later: without it the
   server refuses the collector's address part of the way through its run
   of every probe (`db/observations/openssh-debian-13-default.yaml`
   records exactly that). Leave it out for an older release, which does
   not know the option.

2. Read the observation. `answers` quotes every reply (CR, LF and tab as
   `\r`, `\n`, `\t`; a backslash as `\\`; other bytes as `\xNN`). `matches`
   shows what the current database already makes of each answer. `detail`
   shows what a scan of this build would report beyond product and version
   (the `ssh` or `http` block and the extra information), so a parser fault
   shows up here before it shows up in a scan. `drafts` proposes entries for
   answers nothing specific matched: when a line carries a dotted version
   the draft captures it, otherwise it anchors on the first bytes; for an
   HTTP answer with a page title or a generator element there is also a
   draft with `part: title` or `part: generator` and `layer: application`.

3. Review the draft. Rename the `id`, set `service` and `product`, widen the
   regex only as far as the observed answers justify, and keep `source`
   pointing at the exact `image@digest`. Move it into `db/<family>.yaml`
   and add the build to the file's `observed` list. Before accepting a
   title draft, ask whether the title names the product or only this
   installation: "Portainer" is the product's own; "Acme Ltd intranet" is
   not. Prefer a header or an address the product documents where there is
   one, and say in the family file's comment what an operator can change.

4. Observe a second version where a small tag exists, so the regex is shown
   to generalise.

5. Add the observation file to the `expected` table in
   `db/observations_test.go`, add a line to `expectedAnswers` for each
   detail and each entry a later answer matches, then run `go test ./...`.

6. Remove any image you pulled only for the observation, one image at a
   time, before pulling the next. Compare image IDs, not only names: a tag
   you pull can attach to an image that was already on the machine
   untagged (the same content built or pulled by another project), and
   deleting the tag then deletes that image too. If that happens, pull the
   same digest without a tag to put it back.

### Naming an application

An application behind an anonymous or a generic web server is named, in
order of preference, from:

1. a header the application documents (`X-Jenkins: 2.479.3`), with
   `part: header:<Name>`;
2. an address the application documents as open to anyone, added as an
   HTTP follow-up in `internal/probe/httppaths.go` with the document it
   was read from. Make it a confirming follow-up (`confirming(...)`) when
   the path belongs to one application, so it is never sent to a server
   that application is not on;
3. the page title or the generator element, with `part: title` or
   `part: generator`.

The applications identified today, each `layer: application`:

| Application | Named from | Version from |
|---|---|---|
| OWASP Juice Shop | Page title, or the `X-Recruiting` header | `GET /rest/admin/application-version` |
| Prometheus | Title of the page `GET /` redirects to | `GET /api/v1/status/buildinfo` |
| Jenkins | `X-Jenkins` header | The same header |
| Portainer | Page title | `GET /api/system/status` |
| Container image registry | `Docker-Distribution-Api-Version` header on `GET /v2/` | Not stated |

Server-layer entries added with them: MinIO and the MinIO Console (their
`Server` headers), and Express from its default answers when its
`X-Powered-By` header is off.

## What is not identified yet

Each item below was observed; the database reports what the service
itself states and no more.

- **Version only after sign-in, or never stated.** PostgreSQL (product
  only, except under trust authentication with an existing role, where
  `server_version` is read), Elasticsearch with its default security
  (TLS and 401), the RabbitMQ management interface, Apache Kafka
  (ApiVersions names no version, and Kafka-compatible brokers answer the
  same way), OpenLDAP (the root DSE carries no version), Dovecot and
  Postfix (their default greetings hide it), Caddy, Envoy, Express,
  uvicorn and gunicorn (their headers never carry it), MinIO and its
  console, container image registries (the API states its own version,
  not the product's), and HashiCorp Consul before `/v1/agent/version`
  existed (1.15.10 observed).
- **UDP services that name no software.** An NTP server's answer carries
  its clock and nothing about the program (chrony 4.5 and NTPsec 1.2.3
  observed), and neither the daemons' own query protocols nor anything
  else an ordinary client sends first made either name itself, so both
  are reported as "NTP server". A NetBIOS name service, a multicast DNS
  responder, an IKEv2 responder and a TFTP server are likewise reported
  by protocol: Samba's `nmbd`, Avahi, strongSwan and tftp-hpa were
  observed, and none states its name or version in its first answer.
  Net-SNMP is named from its enterprise number, without a version. A
  RADIUS server is sent only the empty datagram and answers only a client
  it shares a secret with, so it is never identified.
- **Hidden behind a backend.** HAProxy adds no header of its own; it is
  recognised only by its built-in 503 page when no backend server is up.
- **Indistinguishable answers.** Traefik's ordinary entry points, etcd's
  root and InfluxDB 1.x's root all answer an unknown path with the plain
  "404 page not found" of Go's standard library. RaadMap reports "Go
  net/http server" (a generic entry: the language, not the product)
  unless an HTTP follow-up (`/version`, `/api/version`) or a header
  settles it. Express and Connect write the same not-found page byte for
  byte; RaadMap names Express, by far the more widely deployed, and says
  in the record that Connect writes the same.
- **Which registry.** `GET /v2/` shows that a port is a container image
  registry and whether it asks for sign-in. CNCF Distribution, and the
  registries built on it or compatible with it, send the same header, so
  the product behind the API is not named.
- **Protocol, not product.** SMB reports the negotiated dialect and
  whether signing is required: Samba and Windows answer NEGOTIATE alike,
  and identifying further would need SESSION_SETUP, which RaadMap does
  not send. VNC reports the RFB protocol version, which every VNC server
  sends alike.
- **A title the operator changed.** An application named only by its page
  title (Portainer) is not recognised once the title is replaced. Juice
  Shop is still named by its header. An application that draws its title
  with a script after the page loads shows RaadMap only the title in the
  page as served.
- **A server and a framework in one answer.** When one answer names two
  server-layer products (`Server: nginx` and `X-Powered-By: Express`), the
  one whose family file sorts first is reported and the other is not kept
  under `via`; only an application entry keeps the server beside it. The
  `http` block still carries both headers.
- **SSH distributions not observed.** Only Debian's and Ubuntu's comment
  forms are read into `distribution` and `package_revision`. Another
  build's comment (FreeBSD's, Raspberry Pi OS's) is reported as the
  comment, unread, until that build is observed. Ubuntu's revision does
  not name the Ubuntu release, so `os` is `Ubuntu` without one.
- **HTTP/2 and HTTP/3 only.** The HTTP probes speak HTTP/1.1. A server that
  refuses it is reported from its TLS details alone; `tls.alpn` says when
  HTTP/2 is preferred, and an `Alt-Svc` header, when sent, is reported.
- **Details not read yet.** The naming contexts and supported mechanisms
  in an LDAP root DSE (the answer is kept, but reading them needs a BER
  decoder, not a pattern); the TLS versions and cipher suites a server
  accepts beyond the one negotiated; the full list of an SMTP server's
  extensions (the ones that matter for sign-in and encryption are read; a
  missing STARTTLS is not stated, only a present one). The capability
  replies of POP3 and of an IMAP server that does not list capabilities
  in its greeting are read as their RFCs lay them out and were checked
  with test servers, not yet against an observed product: Dovecot, the
  one observed, lists its IMAP capabilities in the greeting, and its
  POP3 observation predates the question.
- **Not observed yet.** OpenSearch (skipped to keep within the image
  budget after Elasticsearch), a second MinIO release (the vendor stopped
  publishing images and its registry no longer serves older tags), and
  servers that only listen on UDP.
