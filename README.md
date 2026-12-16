# RaadMap

RaadMap finds which TCP ports a host has open and identifies the service, product and
version behind each one. It then tells you, without sending anything about your targets
to anyone, which published vulnerabilities may apply to what it found. It also finds
every device on the network it is attached to, hardware address included, even a device
that filters every port. It is one program with its own fingerprint database, written
from scratch and released under the Apache License 2.0.

RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the
CortexTrace team. The name is from the Somali *raad*: a trace, a footprint.

**Status:** in development. Not yet released.

**Scan only systems you own or are authorised in writing to test.** Every example on
this page scans the machine it is run on, `127.0.0.1`, but for the local network
discovery, which looks at the networks the machine is attached to.

## What it does

- **Finds open ports** by ordinary TCP connections to single hosts, lists, ranges and
  CIDR blocks, IPv4 and IPv6. It first checks which hosts answer, tries silent ports
  again, and keeps a pace that starts gently and backs off when the network stops
  keeping up.
- **Finds the devices on your local network** without root: each address of the
  networks the machine is attached to, with its hardware address, the interface it was
  seen on and how it was found. A device must answer address resolution to be spoken to
  at all, so it is found even when it filters every port.
- **Names each device and its maker.** A discovery asks each device it found what it
  calls itself (its multicast DNS name, its NetBIOS name, its UPnP description) and
  names the organisation its hardware address is assigned to, from the public registry
  you download once with `raadmap vendor update`.
- **Identifies each service** from what the service itself says: product, version and,
  where the service states it, the operating system. Beyond that it reports what an SSH
  server offers (algorithms, the distribution's build), what a web server shows (title,
  headers, cookies' attributes, allowed methods), TLS details down to the certificate
  and the key exchange, post-quantum groups included, and what a mail or file transfer
  server says it supports.
- **Names the application, and the server in front of it.** A Jenkins behind nginx is
  reported as Jenkins, with nginx kept beside it; both get their identifiers, and each
  that states its version is matched against the vulnerability index.
- **Matches vulnerabilities offline** against a local index you download once, and marks
  every match for what it is: a lead from a version number, never a finding.
- **Writes for people and for programs:** a readable report on the screen, and XML, a
  form for line tools, or JSON lines in files.
- **Reads the command line you already type.** RaadMap's own long options, and beside
  them the spellings people use for a port scanner (`-p`, `-sV`, `-Pn`, `-T4`, `-oX`),
  each accepted only when RaadMap does what it asks for.
- **Is safe by default.** Every probe is a request an ordinary client sends. None signs
  in, none changes data, none is built to stress or crash a service. Options whose
  purpose is to hide a scan from a network's defenders are refused.

## Install and build

RaadMap needs Go 1.26.4 or later and nothing else. From a checkout of this repository:

```sh
go build ./cmd/raadmap
./raadmap --version
```

That gives one self-contained program, `raadmap`, with the fingerprint database
compiled in. It needs no special privileges to run. There is no packaged release yet.

## Quick start

```sh
# The 1000 most common ports of this machine, with every service identified
./raadmap 127.0.0.1

# Chosen ports, on IPv4 and IPv6 loopback
./raadmap -p 22,80,443,5432 127.0.0.1 ::1

# Every port, at a thousand connections a second, with progress every five seconds
./raadmap -p- -T4 --stats-every 5s 127.0.0.1

# Which addresses of a block are up; no port is scanned
./raadmap -sn 127.0.0.0/30

# Every device on the networks this machine is attached to, with its hardware address
./raadmap --local-network

# Download the registry that names the maker of a hardware address (once)
./raadmap vendor update

# See what a scan would cover, without sending anything
./raadmap -sL 127.0.0.0/30

# More detail in the report, and the reason for every state
./raadmap -v --reason -p 22,80,443 127.0.0.1

# The report on the screen, and every format in files: scan.txt, scan.xml, scan.grep, scan.jsonl
./raadmap -p 22,80,443 -oA scan 127.0.0.1

# JSON lines to another program
./raadmap -q -p 1-1024 -oJ - 127.0.0.1 | jq -r 'select(.port) | .port'
```

`raadmap -h` prints every option, grouped by topic.
**[docs/REFERENCE.md](docs/REFERENCE.md) is the full reference:** each option with what
it does, its default and an example, every accepted spelling, the exact values of the
timing templates, and what is refused and why.

## The report

With no output option RaadMap prints a readable report. This one is a real run of the
command in its heading against two stand-in services the test suite starts on this
machine (`internal/doclab`), and one port with nothing behind it: an SSH server that
sends an exchange recorded from OpenSSH 9.6p1 on Ubuntu 24.04, and a mail server that
answers as Postfix does. A test runs the command again and fails when the report below
is not what it prints, the times a run measures aside. `-n` skips the reverse lookup of
the address, so that the report reads the same on every machine:

<!-- run with no index: raadmap -n -p 20022,20125,20129 127.0.0.1 -->
```text
RaadMap 0.1.0-dev scan report
Started: 2026-12-16 19:17:55 AEDT
Command: raadmap -n -p 20022,20125,20129 127.0.0.1

Scan report for 127.0.0.1
Host is up (0.171 ms median latency).
Not shown: 1 closed tcp port (refused)

PORT       STATE  SERVICE  VERSION
20022/tcp  open   ssh      OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)
    Identifiers:        cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*,
                        cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*
    SSH
      Identification:   protocol 2.0, software OpenSSH_9.6p1, comment Ubuntu-3ubuntu13.20
      Distribution:     Ubuntu, package revision 3ubuntu13.20
      Key exchange:     sntrup761x25519-sha512@openssh.com, curve25519-sha256,
                        curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384,
                        ecdh-sha2-nistp521, diffie-hellman-group-exchange-sha256,
                        diffie-hellman-group16-sha512, diffie-hellman-group18-sha512,
                        diffie-hellman-group14-sha256, ext-info-s, kex-strict-s-v00@openssh.com
      Post-quantum:     sntrup761x25519-sha512@openssh.com
      Host keys:        rsa-sha2-512, rsa-sha2-256, ecdsa-sha2-nistp256, ssh-ed25519
      Ciphers:          chacha20-poly1305@openssh.com, aes128-ctr, aes192-ctr, aes256-ctr,
                        aes128-gcm@openssh.com, aes256-gcm@openssh.com
      MACs:             umac-64-etm@openssh.com, umac-128-etm@openssh.com,
                        hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com,
                        hmac-sha1-etm@openssh.com, umac-64@openssh.com, umac-128@openssh.com,
                        hmac-sha2-256, hmac-sha2-512, hmac-sha1
      Compression:      none, zlib@openssh.com
20125/tcp  open   smtp     Postfix (host name mail.lab.test; message size limit 10240000 bytes; VRFY offered)
    Identifiers:        cpe:2.3:a:postfix:postfix:*:*:*:*:*:*:*:*

Operating system: Ubuntu (as the host's services state it; not measured)
    Identifiers:        cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*

RaadMap done: 1 address scanned (1 up), 3 ports each: 2 open, 1 closed, 0 filtered.
Services: 2 open ports listed; 2 identified, 1 of them with a version; 0 not identified.
Note: Vulnerabilities were not matched: no local index. Build one with "raadmap vuln update".
Finished: 2026-12-16 19:17:55 AEDT
Elapsed: 314ms
```
<!-- /run -->

Each address gets a heading, a line saying whether it answered, a table of its ports
and, under each port, what the service states. A service nothing in the database matched
is shown with what it answered, so you can see it and describe it to the database.
Everything a service sent is treated as untrusted: no control character or escape
sequence reaches your terminal, and no such text can start a line of its own.

## Output formats

| Format | How to get it | Use it when |
|---|---|---|
| Readable report | The default, on standard output; `-oN FILE` for a file | A person will read the result |
| JSON lines | `-oJ FILE`, or `-oJ -` for standard output | A program will read it. This is RaadMap's own, complete format: one object for each reported port, then one for each host |
| XML | `-oX FILE` | A tool that already reads scan results as XML will read it |
| Line form | `-oG FILE` | You want to search the result with `grep`, `awk` or `cut` |
| All four | `-oA BASE` | `BASE.txt`, `BASE.xml`, `BASE.grep` and `BASE.jsonl` |

All four are written from the same finished results, so a fact in one is in the others.
When results go to files the readable report is still shown on the screen; `-q` leaves
it out. `--reason` adds a column saying why each port is in its state, and `-v` prints
the report in full detail. Closed and filtered ports are counted for each host but
listed only with `--show-closed`, `--show-filtered` or `--show-all`.

[docs/OUTPUT.md](docs/OUTPUT.md) describes every format, line and field.

## Vulnerability matching, and your privacy

RaadMap can say which published vulnerabilities may apply to the products and versions
a scan found. It does this **on your own machine**, from a local index.

```sh
# Download the public data once (about seven and a half minutes), and again when you want it fresher
./raadmap vuln update

# See how old the index is and what it covers
./raadmap vuln status

# Ask about one product and version
./raadmap vuln lookup OpenSSH 9.6p1

# Scan: every product found is matched against the index
./raadmap -p 22,80,443 127.0.0.1
```

What this means for privacy:

- **Matching sends nothing.** The matching step of a scan, `vuln lookup` and
  `vuln status` read files on your machine and open no network connection. (The scan
  itself talks to the targets you named and, for their names, to your system's resolver;
  `-n` skips the reverse lookups.)
- **A scan never downloads anything.** Only `raadmap vuln update` uses the network, and
  only when you run it.
- **An update says nothing about your targets.** It asks for the records of every product
  RaadMap can identify, the same list on every machine, whatever you have scanned.
- **Nothing is sent to RaadMap's authors**, by any command.

What a match means: a published record states that the version this service reported is
affected. It does not say the service is vulnerable. A distribution may have fixed the
fault without changing the version number, so every match is reported as a version
match, not confirmed, and is a lead for you to check. A record known to be exploited that
names no release of its product is listed as a product match, version not compared: it
is never left out, and nothing was held against the version.

What the lists hold, in the readable report, the JSON lines and the XML (the
line form carries no vulnerabilities):

- **A match known to be exploited is always listed, and listed first.** No limit cuts it.
  When its record is published under a condition the scan neither established nor ruled
  out, such as "only on Alpine", it is still listed, with that condition on a line of its
  own. A record of that kind that is not known to be exploited is left out and counted,
  and the count says that none of the records it counts is known to be exploited.
- **A record known to be exploited is never absent, even when the scan ruled it out.** A
  record published for Windows only is not a match for a host whose services state
  Ubuntu, and no count of matches holds it. When it is known to be exploited it is still
  listed, in a separate list under its port, with its condition and with what ruled it
  out: `Condition: applies only on Windows; ruled out because port 20022 of this address states Ubuntu.`
  in the example report of [docs/OUTPUT.md](docs/OUTPUT.md).
  It has a count of its own. One that is not known to be exploited is counted and not
  listed.
- **A match that is not about the service is listed last.** A match whose own description
  names only client programs of the product (for an SSH server, the faults of `ssh` or
  `scp`), or a module the server may not load, is marked with that scope and listed after
  the others.
- **A port lists at most 50 matches; `--vuln-limit N` changes that, and `--vuln-limit 0`
  lists every match.** A limit keeps the matches known to be exploited, then the highest
  scores whatever their scope. The report then says how many matched in all, how many are
  not listed and of which kind.

With no index a scan still gives every product its identifiers (CPE 2.3), and the report
closes with one line that says how to build the index. `--no-vuln` leaves identifiers
and vulnerabilities out altogether. The data comes from the US National Vulnerability
Database, the CISA catalogue of known exploited vulnerabilities and the EPSS scores;
none of it is in this repository or in the program.

[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md) explains the commands, how versions
are compared, where matching falls short, and the sources' terms.

## The command line

```synopsis
raadmap [options] target [target ...]
raadmap vuln <update|status|lookup> [flags]
```

**Targets** are host names, addresses, ranges and CIDR blocks, given as arguments, with
`--targets`, in a file with `-iL`, or any mix:

| Form | Example |
|---|---|
| Host name (every address it resolves to) | `localhost` |
| IPv4 or IPv6 address | `127.0.0.1`, `::1` |
| Range on the last octet | `127.0.0.1-4` |
| Full IPv4 range | `127.0.0.1-127.0.0.4` |
| IPv6 range on the last group (hexadecimal) | `::1-a` |
| CIDR block | `127.0.0.0/30`, `::1/128` |

`--exclude` names addresses never to connect to. RaadMap refuses targets that expand
past `--max-targets` addresses (65,536 by default), so a slip such as `/8` for `/28`
stops with a message instead of starting a huge scan.

**Ports** are a comma-separated mix of numbers, ranges and named sets: `-p 22,8000-8100`,
`-p-` for every port, `-F` for the 100 most common, `--top-ports N` for the N most
common. The default is the 1000 most common. The sets are RaadMap's own, built from
IANA registrations and the defaults products document.

**Timing templates** set the rate, the time limits and the retries together:

| `-T` | Name | Connections a second | Time for a port to answer | Retries |
|---|---|---|---|---|
| 0 | `crawl` | 1 | 10s | 3 |
| 1 | `careful` | 5 | 5s | 2 |
| 2 | `gentle` | 25 | 3s | 2 |
| 3 | `normal` (the default) | 100 | 2s | 1 |
| 4 | `brisk` | 1,000 | 1.5s | 1 |
| 5 | `sprint` | 5,000 | 1s | 0 |

The default is gentle on purpose: 100 new connections a second. A scan asked for more
starts at 100, doubles its pace while connections keep being answered and halves it when
more go unanswered than before. [docs/PERFORMANCE.md](docs/PERFORMANCE.md) says what
sets the speed of a scan and how to tune it.

**What RaadMap refuses.** An option is accepted only when RaadMap does what it asks
for; anything else is refused with a message, never silently ignored.

- *Not implemented yet:* half-open scanning (`-sS`), UDP scanning (`-sU`), operating
  system detection by network stack (`-O`), scripts (`-sC`, `--script`) and modes that
  need special privileges (`--privileged`).
- *Out of scope:* every option whose purpose is to hide a scan from a network's
  defenders, such as decoys, forged source addresses and packet fragmentation.

## How a host is scanned

1. **Discovery.** RaadMap opens an ordinary TCP connection to ports 22, 80, 443 and 445
   of each target. A host that accepts or refuses any of them is up; a host that answers
   none is not scanned, and the run says so. A target on a network the machine is
   attached to is also looked up in the operating system's neighbour table and sent one
   echo request where the system allows it: a device that answered address resolution
   is up, and is scanned, whatever its ports do. `-Pn` skips this step, and
   `--local-network` is this step on its own, for every address of the local network
   ([docs/DISCOVERY.md](docs/DISCOVERY.md)). A run that scans no port (`--local-network`,
   `-sn`) then asks each device it found for its names, and every run names the maker
   of a hardware address from the local copy of the registry, when you have downloaded
   one ([docs/VENDORS.md](docs/VENDORS.md)).
2. **The scan.** Each port of each host that is up gets one connection attempt: open
   (connected), closed (refused) or filtered (no answer in time, or reported unreachable
   by the network). A port that gave no answer is tried again, once by default.
3. **Identification.** For each open port RaadMap waits for a greeting, tries the
   requests registered for that port number, attempts a TLS handshake, sends `GET /` and
   a few requests for paths products document as public version or status addresses,
   then the remaining protocol probes. When TLS succeeds every later probe runs inside
   TLS. It stops at the first fingerprint that matches, unless `--depth full` asks for
   every probe. A mail or file transfer server that greets is asked the one question its
   protocol defines for learning what it supports (`EHLO`, `FEAT`, `CAPA`,
   `CAPABILITY`); `--no-capability-questions` turns that off.
4. **Matching.** Each product is given its identifiers and looked up in the local
   vulnerability index, on this machine.
5. **The report** is written when the scan ends.

`--port-budget` caps the time spent identifying one port (20 seconds by default), so a
port that accepts a connection and then says nothing cannot hold a scan up. When the
budget ends identification the report says so, so that an unknown service is never
mistaken for the service's own answer.

## The fingerprint database

The database is a folder of YAML files, one per service family, compiled into the
program. Each fingerprint names the probe it answers, the pattern it matches, what it
identifies, and **where the knowledge came from**: our own observation of a real service
with the exact image it was observed on, an RFC, or the vendor's documentation. Most
entries are made with the collector (`tools/observe`), which starts a service in a
throwaway container bound to `127.0.0.1` and records how it answers. Nothing in the
database is taken from another scanner ([CLEAN_ROOM.md](CLEAN_ROOM.md)).
[CONTRIBUTING.md](CONTRIBUTING.md) states the rule every contribution follows, and
[docs/DATABASE.md](docs/DATABASE.md) the schema, the probes and how to add a
fingerprint.

### Coverage

Every product below was observed live, on the versions shown. "Product only" marks a
service that does not state its version before sign-in, or at all;
[docs/DATABASE.md](docs/DATABASE.md) says why for each.

| Area | Products and versions observed |
|---|---|
| Databases and caches | MySQL 8.4.13, 8.0.46; MariaDB 11.4.14, 10.11.20; PostgreSQL 16.15, 16.6 (product only); MongoDB 8.0.40, 4.2.15; Redis 7.4.11, 7.4.8 (also over TLS); Valkey 8.1.6; memcached 1.6.46, 1.5.22; Apache CouchDB 3.4.3, 3.3.3; InfluxDB 2.7.12, 1.11.8; Neo4j 5.26.35 Community (HTTP and Bolt); Elasticsearch 8.17.0 (product only with security on); etcd 3.6.6, 3.5.17 |
| Messaging | RabbitMQ 4.4.1, 3.13.7 (AMQP; management interface product only); NATS Server 2.15.2, 2.10.29; Apache Kafka 4.1.1, 3.9.0 (product only); Apache ZooKeeper 3.9.7, 3.8.8; Eclipse Mosquitto 2.0.23, 1.6.15 |
| Web servers, proxies and application servers | nginx 1.30.5, 1.27.5; Apache httpd 2.4.49, 2.4.25; Apache Tomcat 11.0.30, 9.0.125; Eclipse Jetty 12.0.42, 9.4.58; lighttpd 1.4.85; Squid 6.13; Traefik 3.3.7, 2.11.66 (API entry point). Product only: Caddy 2.11.9, 2.8.4; HAProxy 3.0.32, 2.8.33; Envoy 1.32.13; Express 5.1.0, 4.21.2 (Connect 3.7.0 answers the same way, and the report says so); uvicorn 0.34.0, 0.30.6; gunicorn 23.0.0, 20.1.0; a server built on Go's standard library (observed on Traefik 3.3.7's ordinary entry point) |
| Applications and platforms | Grafana 11.4.0, 10.4.0; Gitea 1.22.6, 1.21.11; Prometheus 3.0.1, 2.55.1; Jenkins 2.479.3, 2.440.3; Portainer CE 2.21.5, 2.19.5; OWASP Juice Shop 20.5.0, 19.2.1; HashiCorp Consul 1.20.6 (1.15.10 product only); HashiCorp Vault 1.18.5, 1.13.13; MinIO and the MinIO Console, release 2025-09-07 (product only); container image registries (the registry API, observed on CNCF Distribution 3.1.4 and 2.8.3) |
| Mail, directory and naming | Postfix 3.9.11, 3.8.13 (product only); Dovecot 2.4.5 over IMAP, IMAPS and POP3 (product only); OpenLDAP 2.6.8, 2.6.6 (product only); CoreDNS 1.12.0, 1.11.4; ISC BIND 9.20.31 |
| Remote access and file | OpenSSH 10.0p2 (Debian 13), 9.7p1 (Alpine 3.20), 9.6p1 (Alpine 3.19 and Ubuntu 24.04), 9.2p1 (Debian 12); Dropbear 2024.85, 2022.83; vsftpd 3.0.5; SMB 2 and 3 (dialect and signing, observed on Samba 4.19.9); VNC (RFB version, observed on TigerVNC 1.13.1) |
| Generic protocols | HTTP, TLS, SSH, MQTT, AMQP 0-9-1, Bolt, LDAP, DNS, IMAP, POP3, SMTP, FTP, SMB2 |

A service that is not in the table is still reported: its port, what it answered to each
probe, and the service its port number is registered for, marked as a guess.

## Documentation

| Page | What it covers |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | Every option, every accepted spelling, the timing templates, what is refused and why |
| [docs/OUTPUT.md](docs/OUTPUT.md) | The four output formats, line by line and field by field |
| [docs/DISCOVERY.md](docs/DISCOVERY.md) | Finding the devices on the local network: the methods, what each system allows, what is sent and where it falls short |
| [docs/VENDORS.md](docs/VENDORS.md) | Naming the maker of a device from its hardware address: the commands, the registry and why it is not built in |
| [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md) | Vulnerability matching: the commands, how it matches, what a match means, privacy and sources |
| [docs/DATABASE.md](docs/DATABASE.md) | The fingerprint database: schema, probes, what a record states, how to add a fingerprint |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | What sets the speed of a scan, how to tune it, how the pace adapts and how to measure on your own machine |
| [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md) | Using RaadMap responsibly: permission, what it sends and never does, its safeguards on pace and range, and what data it keeps |
| [CLEAN_ROOM.md](CLEAN_ROOM.md) | RaadMap is written independently: its own code and its own fingerprint database |
| [THIRD_PARTY.md](THIRD_PARTY.md) | What is compiled into RaadMap, and under which licences |
| [CHANGELOG.md](CHANGELOG.md) | What each release adds and changes |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute a fingerprint or a change, and the rules a contribution must keep |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability in RaadMap, and how RaadMap protects the person running it |
| [GOVERNANCE.md](GOVERNANCE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Who decides what goes into RaadMap, and how people in the project treat each other |

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
```

The tests connect to nothing but this machine. The examples of program output in the
documentation are runs, and a test repeats each one against stand-in services that
listen on ports 20020 to 20029, 20125 and 20129 of the loopback address
(`internal/doclab`); it waits for another run of the tests to free them, and fails with a
message naming the port when some other program holds one. After a deliberate change to
what the program prints, `go test ./cmd/raadmap -run DocumentedExamples -update`
rewrites the examples. Dependencies and their licences are listed in
[THIRD_PARTY.md](THIRD_PARTY.md).

## Credits and contact

RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the
CortexTrace team ([AUTHORS](AUTHORS)). To cite it, use [CITATION.cff](CITATION.cff).

For everything about RaadMap, write to `info@cortextrace.com`. That is also the address
for a vulnerability report: [SECURITY.md](SECURITY.md) says what to send, and asks you
not to open a public issue for one.

## Licence

Copyright 2026 CortexTrace. Released under the Apache License 2.0: see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
