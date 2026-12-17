# Changelog

Every change a user of RaadMap will notice is recorded in this file. The layout follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/): the newest version comes
first, and within a version the changes are grouped as Added, Changed, Deprecated,
Removed, Fixed and Security.

## [Unreleased]

Nothing yet.

## [0.1.1] - 2026-12-18

A security release: every fix below came from our own review of 0.1.0, each proved
before it was fixed and held by a test. Upgrading is recommended.

### Changed

- An option RaadMap does not support is refused with a shorter message.

### Security

- `--resume` without targets writes only beside the file it continues: every output of
  the recorded command line must lie in that file's folder, none may be a symbolic link,
  and its JSON lines must be the file itself. The recorded command line is printed on
  standard error before the scan starts, whatever `-q` says.
- A results file RaadMap creates is readable by its owner alone, and a results file
  named in a folder other users may write is never opened through a symbolic link.
- `--exclude-ports` holds for the name lookup and local network discovery of `-sn` and
  `--local-network`: a lookup whose port is excluded is not sent, and a device's UPnP
  description is fetched only from a port that is neither excluded nor fragile.
- A device's UPnP description is read within 64 KiB and a bounded depth of nesting, one
  element at a time, so a hostile description costs little memory to read.
- The host discovery RaadMap chooses for a packet run that names none leaves the ports
  `--exclude-ports` names alone.
- `-PA`, `-PU` and `-PY` leave the ports `--exclude-ports` names out, their default port
  included, and a method left with no port is refused before anything is sent; a UDP
  scan adds its own discovery datagram only when its port is not excluded.
- The IP protocol scan and the route trace never send to a port `--exclude-ports`
  names: a fixed port that is excluded is replaced by the next one that is not, and the
  run says so. Every segment, datagram and connection a scan makes is checked against
  the excluded ports where it leaves.
- A greeting is read for a mail, news or file transfer banner only when it opens with
  the reply code such a server sends, so a port that sends a run of digits or other
  noise is not named a product and gives its host no operating system.
- `raadmap vuln update` and `raadmap vendor update` are refused when run as root through
  `sudo`, so they never leave files owned by root in a user's own folders.
- `install.ps1 -Uninstall` removes only the files a release installs, and the install
  folder only when nothing else is left in it; the install writes into a folder that
  holds other files only with `-IntoNonEmptyFolder`. Neither install nor uninstall goes
  through a folder that is a link, such as a junction, inside the install folder.
- `install.sh --uninstall` removes a file only when it is RaadMap's, and leaves and names
  anything else of the same name, such as a package manager's link or another program's
  completion; the install never writes over a program of the same name that is not
  RaadMap's.
- With a version named, both install scripts install that version only, and stop when the
  release they are given, from a mirror for example, is another; both print the version
  before installing.

## [0.1.0] - 2026-12-17

The first release. Every archive is listed in `SHA256SUMS`, which is signed with the
RaadMap release key; the README shows how to check it.

### Added

#### Scanning

- A TCP connect scan that needs no special privileges: each port gets an ordinary
  connection and ends as `open`, `closed` or `filtered`, each with the reason.
- A half-open scan, `-sS` (`--syn`), for those who ask for it: a SYN to each port, a
  SYN-ACK read as open and answered with a reset, a reset read as closed, and silence
  or an ICMP unreachable report read as filtered. It uses the same pace, retries and
  host groups, and services are identified afterwards by ordinary connection. It needs
  root, or on Linux the capability `CAP_NET_RAW`; without the right RaadMap stops
  before sending anything, says what is needed and never scans by connection in its
  place. It is offered on Linux, macOS and the BSD family, and refused on Windows.
- `--packet-trace`: a line on standard error for every segment a half-open scan sends
  and every answer it reads, for every connection attempt of a scan by connection, and
  for every datagram exchange of a UDP scan.
- A packet layer (`internal/packet`) that builds and reads IPv4, IPv6 and TCP headers
  with their checksums, reads ICMP unreachable reports, and matches every reply to the
  probe that caused it in one place.
- Targets as host names, IPv4 and IPv6 addresses, ranges and CIDR blocks, given as
  arguments, with `--targets` or in a list file (`-iL`). `-4` and `-6` keep a scan to
  one address family. A word that cannot be a host name is refused with the reason
  before anything is looked up.
- Exclusions (`--exclude`, `--exclude-file`, `--exclude-ports`): addresses and ports
  RaadMap never connects to. A name in an exclusion that cannot be resolved stops the
  run.
- A limit on how many addresses a run may expand to (`--max-targets`, 65,536 by
  default), so a slip in a CIDR block stops with a message.
- Ports as numbers, ranges, open-ended ranges and `topN` sets from RaadMap's own
  ranking. The default is the 1000 most common; `-F` is the 100 most common and `-p-`
  is every port.
- Host discovery by TCP connection to ports 22, 80, 443 and 445, or, in a run with the
  right to send packets of RaadMap's own making and a target on no attached network,
  by a SYN to each of those ports, an echo request, an ACK to port 80 and a timestamp
  request, so a host that answers any one of them is found; a scan of fewer ports than
  that goes straight to its ports, so a host that answers there alone is never lost. `-Pn` skips it, `-sn`
  stops after it, and `-sL` lists what a scan would cover without sending anything. A
  target on a network the machine is attached to is also found through the operating
  system's neighbour table, whatever its ports do.
- A UDP scan (`-sU`, `--udp`) that needs no special privileges, alone or in the same run
  as the TCP scan (`-sU -sT`, or `-sU -sS` with a half-open TCP scan). A UDP port ends
  as `open` (it answered), `closed` (the host reported that nothing listens there),
  `filtered` (the network reported it unreachable) or `open|filtered` (nothing came
  back), each with the reason. The default is RaadMap's own 100 most common UDP ports.
- Requests in the service's own protocol for the common UDP services, so that an open
  port answers: DNS, NTP, SNMP (versions 1, 2c and 3), NetBIOS name service, SSDP,
  multicast DNS, memcached, IKE, TFTP and STUN, and over UDP the services of a Windows
  domain controller: Kerberos (88), the LDAP ping and a root DSE read (389) and the
  password change service (464). Every other port is sent an empty datagram. A DHCP
  server and a RADIUS server are deliberately sent nothing more.
- Off-port UDP requests. When services are identified, a UDP port no request is written
  for that stays silent, or answers only the empty datagram, is asked in turn with the
  SNMPv3 discovery message (no community, no user), a DNS question and a STUN Binding
  request, so that an SNMP agent on a port of its own choosing (16100 in Conpot, 1161
  for an agent run by an ordinary user) is found and named. A port that answers one of
  them in its protocol is sent that protocol's other requests and nothing else; the UDP
  ports industrial and building controllers use, listed in
  [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md), are never asked this way unless
  `--probe-fragile-ports` is given, and a host with more than 25 silent UDP ports is
  not asked at all.
- A pace for UDP that reads a host's limit on error messages from its replies: when a
  host is seen holding back the messages that mark its ports closed, the datagrams to
  it are spaced out and its silent ports asked again, so a closed port is not reported
  as `open|filtered`.
- An ACK scan (`-sA`) that reports each TCP port `unfiltered` or `filtered`, a window
  scan (`-sW`) that reads the receive window of the reset, and a FIN-ACK scan (`-sM`)
  that reports a silent port `open|filtered`, each with what its states can and cannot
  tell. They list, without being asked, the few ports of a host that stand out.
- An SCTP INIT scan (`-sY`): an INIT-ACK is `open`, an ABORT `closed`, silence or an
  unreachable report `filtered`. Its default ports are every port IANA registers for
  SCTP, and `S:` marks SCTP ports in `-p`.
- An IP protocol scan (`-sO`) that says which protocols on top of IP a host speaks,
  each named from RaadMap's copy of the IANA registry of protocol numbers, paced to a
  host's limit on unreachable reports as the UDP scan is.
- Host discovery by ACK (`-PA`), UDP datagram (`-PU`), SCTP INIT (`-PY`) and ICMP
  timestamp and address mask requests (`-PP`, `-PM`), with port lists where they take
  ports, combinable with each other and with `-PS`. `-PE` reaches a target that is not
  on an attached network with an echo request of RaadMap's own making. A scan of UDP
  ports alone that names no method adds a datagram to port 33434 by itself. The report
  says what each host answered (`found_by`, `found_reason`).
- `--traceroute`: the route to each host that is up, hop by hop with its time to live
  and round trip, in every output format. It is traced with a probe the scan learnt the
  host answers, sent as it was answered: an ACK to a port only an ACK reached, an INIT
  to an SCTP port, the probe of discovery that found the host, and so on, never a SYN
  to a port that answered only another segment.
- With `-Pn`, an address that answers nothing is reported up because `-Pn` said so, in
  every format (`found_by` `assumed` in the JSON lines, the status reason `user-set` in
  the XML, `Status: Up` in the line form), never down or as not having answered.
- A port these scans find filtered by an ICMP reject names the reject by its code
  (`admin-prohibited`, `host-unreachable`, `port-unreachable` and the other codes of
  RFC 792, RFC 1122, RFC 1812 and RFC 4443) in every format, and the ports not listed
  are counted by reason (`rejected` on the host's JSON line, one `extrareasons` element
  for each reason in the XML).
- Each of these needs the right to send packets of RaadMap's own making; without it the
  run stops before sending anything and names every option that needs it. None is
  offered on Windows, which says so.
- `U:` and `T:` in a port expression (`-p U:53,161,T:22`), each holding for the items
  after it. A port marked for a transport the run does not scan is refused with a
  message.
- Retries for ports that gave no answer, and only for those. A port this machine could
  not test is counted as untested, never reported as filtered.
- A gentle default pace of 100 new connections a second, a ceiling of 10,000, and a
  pace that adapts: it climbs while connections are answered and backs off when the
  network stops keeping up.
- Timing templates `-T0` to `-T5` with RaadMap's own values, and options for each part
  of them: rate, attempts in flight, time limits, retries, host groups and a time limit
  for each host.
- Reverse name lookups that run beside the scan, are bounded by a time limit, and are
  treated as untrusted text.
- A clean stop on Ctrl-C: what was found is written to every output, and the closing
  remarks say what was left untested.

#### Local network discovery

- `--local-network` finds every device on the networks the machine is directly attached
  to, without root: each address with its hardware address, the interface it was seen
  on and how it was found. A device must answer address resolution to be spoken to at
  all, so it is found even when it filters every port.
- The ways a device is found, each named in the report: the operating system's
  neighbour table, an echo request where the system allows one without privileges, an
  empty datagram, a connection, and for IPv6 one request to the all-nodes group of
  each attached link. `-PR` and `-PE` name the neighbour methods for a host discovery,
  `-e` keeps a run to one interface, and `--discovery-passes` sets how many times a
  silent address is tried.
- Gentle by construction: a pass sends an address one datagram or one connection
  attempt, at the pace of the scan. A discovery with no target sweeps private ranges
  only, and a network of public addresses is swept only when you name it.
- A device the system remembers from before the run and that gave no answer during it
  is reported as held from earlier, and never counted as up.
- A table of the devices at the end of the readable report, and the same facts in the
  JSON lines, the XML document and the line form.
- Caveats: when the neighbour table could be read only in part, or not at all, the run
  says so in a note while it runs and in the report itself, in the JSON lines and the
  XML document as well, because a device may then have been missed.
- Readers of the neighbour table for macOS and Linux (and, compiled but not run, the
  BSDs). On a system RaadMap has no reader for, a discovery that asks for the table is
  refused with the reason.

#### Device names and makers

- In a run that scans no port (`--local-network`, `-sn`), each device found is asked
  what it calls itself: the names its address resolves back to, its multicast DNS name
  and the services it announces, its NetBIOS name and workgroup, and the friendly name,
  maker and model in its UPnP description. A device is sent at most three datagrams and
  one HTTP request, at its own address and nowhere else.
- `-n` leaves reverse DNS out of those names as it leaves out every reverse lookup, and
  a device with a public address is asked directly only when you named it as a target.
- The maker of a device from its hardware address, from the IEEE Registration
  Authority's public lists. The lists are not in the program: `raadmap vendor update`
  downloads them once, `vendor status` shows what the local copy holds and `vendor
  lookup` names the maker of an address. A scan never downloads anything.
- An address set by software or randomised for privacy is reported as such and is
  never given a maker; a multicast or broadcast hardware address is never reported as a
  device.

#### Identification

- A fingerprint database compiled into the program: 171 fingerprints in 68 family
  files, each recording where its knowledge came from (RaadMap's own observation of a
  named image, an RFC, or vendor documentation). The coverage table in
  [README.md](README.md) lists the products and the versions observed.
- Identification of UDP services from the answer that shows the port open: CoreDNS,
  ISC BIND and dnsmasq with their versions, memcached, coturn and MiniUPnPd with
  theirs, Net-SNMP by product, Samba as an Active Directory domain controller from the
  root DSE read over UDP, the domain, forest, controller name, site and roles from the
  LDAP ping, the Kerberos KDC and password change service with the realm, and NTP,
  NetBIOS name service, multicast DNS, IKEv2, TFTP and STUN by protocol. Each
  fingerprint was written from a service run in a container and recorded in
  `db/observations`, or from the RFC.
- Probes that are each the opening an ordinary client of the protocol sends: a wait
  for the service's greeting, `GET /`, and the first exchange of Redis, memcached,
  PostgreSQL, MQTT, MongoDB, AMQP, Bolt, Kafka, ZooKeeper, LDAP, DNS and SMB. None
  offers a credential and none changes data.
- TLS: the protocol, cipher suite, key exchange group (post-quantum groups included),
  the certificate's identity, key and validity, and the application protocol the server
  selects. When a handshake succeeds every later probe runs inside TLS.
- Follow-up requests for addresses products document as public version or status
  endpoints, and confirming follow-ups sent only to a port already named as that
  application.
- Detail beyond product and version: an SSH server's identification, algorithms and
  distribution build; a web server's status, title, headers, cookie attributes, allowed
  methods and where it redirects; the sign-in a database asks for; and what a mail or
  file transfer server says it supports.
- File sharing over NetBIOS on port 139 is named as port 445 is: in the NetBIOS
  session it already opens, the `netbios-session` probe goes on to the same
  unauthenticated NTLM step as port 445 and stops at the server's challenge, so a Samba
  server on port 139 is reported as Samba with its dialect, its message signing, its
  computer and domain names and its NTLM version, where it was reported only as an SMB
  server. No connection is added and no sign-in is completed.
- memcached's general-purpose statistics (`stats`), asked on port 11211 only when the
  `version` command did not name the port: a server that answers `version` with an
  error, as Dionaea's memcached service does, is now named memcached with the version,
  libevent release and pointer size its statistics state. A memory limit under one
  megabyte, which memcached cannot be given, is a honeypot signature of Dionaea.
- Capability questions for SMTP, FTP, POP3 and IMAP, asked on the connection the
  greeting arrived on. `--no-capability-questions` switches them off.
- Fragile ports hear only their own protocol: a port that industrial controllers or raw
  printers use (Modbus, S7, DNP3, EtherNet/IP, IEC 60870-5-104, OPC UA, printing 9100
  to 9107 and others) gets the greeting wait and the probes written for it, and no
  probe written for another protocol, which can stop a controller or print a page. The
  port's record says so. `--probe-fragile-ports` sends every probe.
- Identification of three device protocols, each from a request the protocol defines
  for a client to learn what it is talking to. PPTP servers on port 1723 state their
  protocol version, host name, vendor and firmware revision. Siemens S7 controllers are
  asked, one step at a time and only while the device accepts each step, to set up S7
  communication and to read their component and module identification lists, which
  give the module name and type, order number, firmware version, serial number and
  plant designation; nothing is written, started or stopped. EtherNet/IP devices on port
  44818 answer ListIdentity with their vendor, device type, product code, revision,
  serial number and product name. The S7 connection request is also sent, last of all,
  to an ordinary port nothing else has identified (at full depth, `--depth full` or
  `-A`, to every open port that is not fragile, identified or not), and goes no further
  where it is not confirmed; the PPTP and EtherNet/IP requests stay on their own ports.
- The application and the server in front of it: an application is reported as the
  product, with the web server kept beside it.
- Recognition of server software from the error page it writes, whichever path drew
  the page.
- Three depths of identification (`light`, `standard`, `full`) and a time budget for
  each port (`--port-budget`), so a silent service cannot hold a scan up.
- For a port nothing identified: every probe's answer, quoted and bounded, and the
  service the port number is registered for, marked as a guess. The registry is built
  from the IANA registry and from the defaults products document.
- The operating system as the host's services state it, never as a measurement.
- The fingerprint collector, `tools/observe`, which starts a service in a throwaway
  container bound to `127.0.0.1`, records how it answers every probe, and drafts
  fingerprints that cite the exact image digest. With `-address` it observes a
  service already running instead, over TCP or UDP, so a program can be kept on an
  isolated network with the collector run inside it. The 156 observations behind the
  database are stored and replayed by the tests.

#### Output

- A readable report on standard output by default, and `-oN` for a file.
  It wraps at 80 columns, the width of a standard terminal, and a version too
  long for its row continues under the `VERSION` column.
- JSON lines (`-oJ`), RaadMap's own complete format: one object that names the run,
  then one for each reported port, then one for each host, then one for each caveat of
  the run.
- An XML document (`-oX`) in the layout existing readers of scan results expect, with
  everything else RaadMap knows in elements of its own namespace.
- A line form (`-oG`), for `grep`, `awk` and `cut`: for each host a status line of its
  own, which line tools search to list the hosts that are up, and a second line with
  its ports and everything else. The brackets after the address hold the name you gave
  or the first name the address resolves back to.
- An HTML report (`-oH`): one page for a browser that shows every host, port, service
  and vulnerability, says why each port is in its state and names the way each
  transport was scanned, with the evidence behind each identification folded beneath
  its port. It is a single file that fetches nothing, reads in full with scripts off,
  follows the system's light or dark setting and prints cleanly. Text a scanned host
  sent is shown as text whatever markup it holds, and a policy in the page forbids the
  browser to load or run anything RaadMap did not write.
- `-oA` for all five at once. Every format is written from the same finished results
  through one writer, so a fact in one is in the others.
- Cleaning of everything a scanned service sent, in every format: no control character
  or escape sequence reaches a terminal, and no such text can forge a line, a field, a
  port or an element. A backslash in such text is written as two, so every backslash in
  a value begins an escape RaadMap wrote and the value reads back exactly, and a long
  value is cut after a whole character or a whole escape, never inside one. Every line a
  command prints on the screen is cleaned the same way, the messages of the `vuln` and
  `vendor` commands included. A word of the command line that a message repeats is shown
  the same way by every command, with nothing left out of it. In every JSON form, the
  answers of `vuln lookup -json` and `vuln status -json` as the JSON lines of a scan, a
  character that does not print is written as an escape, and a reader of the JSON gets
  back the exact text. A field read out of an answer (an SSH server's software and
  comment, a page's title and generator, a response header, a device's name, and a
  product or version filled from them) keeps what the service sent but for its white
  space, and each format writes it out once: an escape character the service sent reads
  `\x1b`, and the four characters it typed to look like one read `\\x1b`.
- Colour on a terminal: in the readable report and on standard error each area has its
  own colour (port states, service names, labels, vulnerabilities by severity with a
  mark on those known to be exploited, notes, errors and the closing summary). A pipe
  and a file get plain text, a file named with `-oN` or `-oA` is never coloured, and
  `--color auto|always|never` (also `--colour`), `NO_COLOR` and `TERM=dumb` decide
  otherwise. The words are the same with colour off, and only RaadMap's own writer adds
  a colour, after the text is cleaned, so a scanned service cannot colour your terminal.
  The `vuln` and `vendor` commands and `--iflist` are coloured by the same rules and
  take the same option, the shells' completions offer its three values after any of its
  spellings, for those commands as well as for a scan, and a Windows
  console switched to colour is given back as it was when RaadMap exits. The closing
  summary wraps under its first word, as a note does.
- `--reason` for why each port is in its state in the readable report, `-v` for full
  detail, and
  `--show-closed`, `--show-filtered` and `--show-all` to list ports that are not open.
- Closing notes and remarks that say what the results do not cover: hosts not scanned,
  addresses excluded, ports left untested.
- Progress on standard error with `--stats-every`, and `-q` for silence.
- Exit codes: 0 for a scan that ran to its end, 1 for one that could not start or
  finish, 2 for a mistake on the command line or a refused option.

#### Vulnerability matching

- Product identifiers (CPE 2.3) for the products and operating systems the database
  reports, from a table checked against the Official CPE Dictionary; the table also
  says which answers have no identifier, and why. Identifiers are added to every scan
  and need no download.
- An offline vulnerability index built from the US National Vulnerability Database, the
  CISA catalogue of known exploited vulnerabilities and the EPSS scores, with the
  commands `raadmap vuln update`, `vuln status` and `vuln lookup`.
- Matching after every scan, on the user's own machine: the matching step opens no
  network connection, and a scan never downloads anything. `--no-vuln` switches it off.
- Every match reported as a version match that is not confirmed: a lead to check,
  never a finding.
- Version comparison that reads versions as people do, and that honours a record's
  conditions: a record published for one edition, or for a product together with
  another, is applied only when that is known, and otherwise left out and counted.
- An update that keeps to the request limits the NVD publishes, can be interrupted and
  continued, bounds everything it reads, and replaces the index in one step.
- The sources' notices, printed by the `vuln` commands and at the end of a report that
  lists a vulnerability.
- Precision of a match. The server in front of an application is given its identifiers
  and matched like the product behind it, and each entry says which product it is for.
  A port that states an operating system carries that system's identifier as well.
- The scope of a match, read from the record's own published description against a
  table of each product's programs and modules: an entry that names only a client
  program, or an optional module, is marked so and listed after the others. Nothing is
  hidden.
- A match known to be exploited is always listed, and listed first. No limit cuts it,
  and a condition the scan could not establish does not remove it: it is listed with
  the condition on a line of its own. A record of that kind that a stated operating
  system rules out is listed apart, with what ruled it out, and is counted with no
  match.
- `--vuln-limit N` sets how many vulnerabilities one port lists, in the readable
  report, the JSON lines, the XML and the HTML report; every cut is counted, and every
  count a closing note gives is in the JSON lines and the XML as well.
- No vulnerability data in the repository or in the program: each user downloads it
  from its publisher.

#### Command line

- Help text and reference documentation generated from the program's own table of
  options, so both always agree with what the program accepts.
- RaadMap's own long options, and beside them the spellings people already type for a
  port scanner (`-p`, `-sV`, `-Pn`, `-T4`, `-oX`), each accepted only when RaadMap does
  what it asks for.
- A message for every recognised option RaadMap does not support, so none is silently
  ignored.
- `-A` with RaadMap's own meaning, and a note at the start of the run that says what
  it turns on.
- No guessing: an unknown option stops the run with the nearest known name, a wrong
  value stops it with a working example, and options that cannot both be honoured are
  reported as a mistake.
- `-h` for every option grouped by topic, and `--version`.

#### Installing

- Ready-made programs, so that nobody has to build RaadMap: archives for Linux, macOS,
  Windows and FreeBSD, `.deb` and `.rpm` packages, a Homebrew formula and a Scoop
  manifest. Each release has one file of SHA-256 checksums, signed with the RaadMap
  release key; the signature is checked with `ssh-keygen`, which is part of OpenSSH.
- Install scripts: `install.sh` for Linux, macOS and FreeBSD and `install.ps1` for
  Windows. Each checks the release's signature and the download's checksum before it
  unpacks anything, puts the program on the PATH, and removes it again on request.
- A short name, `raad`, installed beside `raadmap`. It is the same program. Where
  another program already has that name, `install.sh` leaves it alone and installs
  nothing under the short name.
- A manual page, `raadmap(1)`, and completion with the Tab key for bash, zsh, fish and
  PowerShell, all generated from the option table. `raadmap man` and
  `raadmap completion SHELL` print them.
- A release build reports the version of its release. A build from the source tree
  still reports `0.1.0-dev`.

#### Documentation

- [README.md](README.md), the front door.
- [docs/REFERENCE.md](docs/REFERENCE.md): every option, spelling and timing template,
  generated from the program's own table.
- [docs/OUTPUT.md](docs/OUTPUT.md): the five formats, field by field, with examples the
  tests keep current.
- [docs/DATABASE.md](docs/DATABASE.md): the schema, the probes, the source rules and
  how to add a fingerprint.
- [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md): the commands, how matching
  works, what a match means, privacy and sources.
- [docs/DISCOVERY.md](docs/DISCOVERY.md): finding the devices on the local network, what
  is sent, what each system allows and where it falls short.
- [docs/VENDORS.md](docs/VENDORS.md): naming the maker of a device, the `vendor`
  commands and why the registry is not built in.
- Examples that are runs: every example of program output on a page is what its command
  printed against stand-in services, recorded data and a scripted local network.
- [docs/PERFORMANCE.md](docs/PERFORMANCE.md): what sets the speed of a scan, how to
  tune it and how to measure it on your own machine.
- [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md): permission, what RaadMap sends
  and never does, and what data it keeps.
- [CLEAN_ROOM.md](CLEAN_ROOM.md) and [THIRD_PARTY.md](THIRD_PARTY.md): that RaadMap is
  written independently, and what is compiled into it under which licences.
- The project's own papers: [NOTICE](NOTICE), [AUTHORS](AUTHORS),
  [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md),
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md),
  [CITATION.cff](CITATION.cff), the issue templates and the pull request template.

#### Options that needed no hand-made packet

- `--dns-servers LIST` resolves every name of a run (targets, exclusions and reverse
  names) through the DNS servers named, by datagram and over TCP for an answer too long
  for one, in place of the operating system's resolver. A server must be given as an IP
  address. `--system-dns` states the default.
- The wait for a TCP port adapts to each host, from the smoothed round-trip time of its
  answers and its variance (RFC 6298), between `--min-rtt-timeout` (100ms by default)
  and `--timeout` (`--max-rtt-timeout`), for the connection scan and the half-open scan.
  `--initial-rtt-timeout` sets the wait before a host has answered. No port is settled
  as filtered or `open|filtered` on a shortened wait: the last try of a port waits the
  whole `--timeout`, the ports of a retry sample are waited for the whole `--timeout`,
  and a port the sample holds back whose every try was shortened gets one try that waits
  it in full, sent beside the sample's own tries, before it is settled. A UDP port is waited for the whole `--timeout` unless
  `--initial-rtt-timeout` or `--min-rtt-timeout` is given; its wait then adapts as well,
  and each request a UDP port is sent gets one try that waits the whole `--timeout`. A
  try given up on a shortened wait counts neither way for the pace: only silence that
  lasted the whole `--timeout` slows a scan down. For UDP a port silent on one try and
  reported on a later one shows a host holding its reports back when one of its silent
  tries waited the whole `--timeout`, or when the report came within three quarters of
  the shortened wait it was silent on; a report that came about as late as that wait was
  slow, and slows nothing. A host whose silent UDP ports had shortened tries is asked
  about up to 64 of them once more, a rest of 1.1 seconds after its latest report,
  before any is called `open|filtered`, so that a host whose allowance of error messages
  ran out before its tries did is still recognised.
  Under `-sS` a SYN-ACK that comes after a shortened try is still read, so a port slower
  than `--timeout` can read `open` where the fixed wait reads it `filtered`, by design. The
  readable report shows each host's figures with `--reason` or `-v`, with which tries
  are shortened and which wait the whole `--timeout`; the JSON lines carry them as
  `answer_wait` and the XML in `times` and `raad:answer_wait`.
- `--max-scan-delay TIME` sets the slowest pace a scan may be brought to when
  connections go unanswered, written as the longest gap between two connections.
- `--resume FILE` continues a scan that was stopped, from the JSON lines it wrote:
  finished addresses are kept, the others are scanned, and one complete report is
  written in every format. A file that is not RaadMap's, or was written for other
  targets, ports or options, is refused with the reason.
- A host the scan was stopped on carries `"unfinished":true` in the JSON lines,
  `unfinished="true"` on `raad:hostdetail` in the XML, and the readable report and the
  HTML report say `Unfinished:`.
- `--append-output` adds a run to its results files instead of replacing them. An XML
  file that already holds a document is refused, because a file of two documents is
  not XML.
- `--stylesheet ADDRESS`, `--webxml` and `--no-stylesheet`: the XML report may name an
  XSL stylesheet. RaadMap's own, `docs/raadmap.xsl`, turns the report into one HTML
  page.
- `--version-trace` shows every request identification sends and the first bytes of
  every answer, escaped, on standard error.
- `--iflist` lists the machine's interfaces and routes and exits.
- `--noninteractive` is accepted: RaadMap never reads the keyboard during a scan.

### Changed

- **An echo service is no longer named as the service it echoes.** A service that
  sends every byte back returns RaadMap's own request as its answer. An SMB2 answer
  must now carry the flag that marks a server's response, an SMB1 answer its reply
  flag, a debugger agent must answer the version request with a reply packet, and a
  PPTP message only a client sends is not read as a server's; before, an echo on 445,
  5005 or 1723 was named an SMB, JDWP or PPTP server. A test sends every TCP probe to
  an echo and refuses any match of the probe's own protocol, as one already did for UDP.
- **The collector asks a protocol's other UDP requests as a scan does**, only after an
  answer a fingerprint of that protocol matches, so the SNMP community reads follow an
  SNMP answer and nothing else.
- **KNXnet/IP (3671) and the CODESYS gateway (1740 to 1743) join the fragile UDP
  ports**, which hear no request written for another protocol.
- **A UDP port keeps the facts of each answer of its protocol.** On a domain
  controller's UDP 389 the root DSE names the product and the LDAP ping states the
  site and roles; the record now carries both.

- **The JSON lines have a new first line.** They open with a line that names the run
  (`"record":"run"`): the program, the layout, the version, the command line, the start
  and a code for what the scan was asked to do, which `--resume` reads. A reader that
  took the first line for a port meets this line first. A port's line still has no
  `record` key, so a reader that skips every line with one reads the ports as before.
- **The wait for a TCP port adapts by default.** It was the same `--timeout` for every
  port; for the connection scan and the half-open scan it now follows each host's
  answers, between `--min-rtt-timeout` and `--timeout`, and no port is settled as
  filtered on a shortened wait. A UDP port is still waited for the whole `--timeout`,
  because a service can take far longer to answer a request than its host takes to
  report a closed port; giving `--initial-rtt-timeout` or `--min-rtt-timeout` makes the
  wait for a UDP port adapt as well. Give `--min-rtt-timeout` the value of `--timeout`
  for the fixed wait everywhere. A try given up on a shortened wait neither speeds the
  pace up nor slows it down, and the try a port held back by the retry sample is owed is
  sent beside the sample's own, so a `-T4` scan of a host with filtered ports is no
  slower than with the fixed wait. In our laboratory a host with 200 closed ports, 200 a
  filter drops and one service took 8.1 seconds instead of 13.0 at `-T3`, and 2.5
  instead of 3.9 at `-T4`, with the same state for every port in five runs of each.
- **`-PE` reaches a target that is not on an attached network.** Named alone it used to
  refuse such a target, and named with `-PS` it sent it nothing. It now sends it an
  echo request of RaadMap's own making, which needs the right to send such packets; on
  an attached network it keeps to the unprivileged echo request. With `--unprivileged`
  a target elsewhere is refused, with the reason.
- **A match that names the operating system wins a tie.** Between two answers that
  name the same product and version, the one that also states the operating system
  is now kept, so an SNMP agent first named by its engine ID is reported with the
  system its description states.
- **The generic SNMPv3 fingerprint needs a Response or a Report.** It matched any
  SNMPv3 message, a copy of RaadMap's own discovery request included, so an echo
  service sent that request would have been named an SNMP agent. It now needs the
  Response or Report PDU an agent answers with (RFC 3416 s3, RFC 3414 s4), and a test
  holds every fingerprint to matching no UDP request sent back as it went out.
- **The readable report heads a table of IP protocols alone `PROTOCOL`**, and the
  closing line of each host in the detailed log names every transport the scan tried.

[Unreleased]: https://github.com/CortexTrace/raadmap/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/CortexTrace/raadmap/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/CortexTrace/raadmap/releases/tag/v0.1.0
