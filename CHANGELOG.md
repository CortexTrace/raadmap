# Changelog

Every change a user of RaadMap will notice is recorded in this file. The layout follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/): the newest version comes
first, and within a version the changes are grouped as Added, Changed, Deprecated,
Removed, Fixed and Security.

## [Unreleased]

Nothing has been released yet. The entries below describe what is on the `main` branch
today and will become version 0.1.0. Until then the program reports its version as
`0.1.0-dev`.

### Added

#### Scanning

- A TCP connect scan that needs no special privileges: each port gets an ordinary
  connection and ends as `open`, `closed` or `filtered`, each with the reason.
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
- Host discovery by TCP connection to ports 22, 80, 443 and 445. `-Pn` skips it, `-sn`
  stops after it, and `-sL` lists what a scan would cover without sending anything. A
  target on a network the machine is attached to is also found through the operating
  system's neighbour table, whatever its ports do.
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
- Readers of the neighbour table for macOS and Linux (and, compiled but not yet run, the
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

- A fingerprint database compiled into the program: 100 fingerprints in 52 family
  files, each recording where its knowledge came from (RaadMap's own observation of a
  named image, an RFC, or vendor documentation). The coverage table in
  [README.md](README.md) lists the products and the versions observed.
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
- Capability questions for SMTP, FTP, POP3 and IMAP, asked on the connection the
  greeting arrived on. `--no-capability-questions` switches them off.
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
  fingerprints that cite the exact image digest. The 121 observations behind the
  database are stored and replayed by the tests.

#### Output

- A readable report on standard output by default, and `-oN` for a file.
- JSON lines (`-oJ`), RaadMap's own complete format: one object for each reported
  port, then one for each host, then one for each caveat of the run.
- An XML document (`-oX`) in the layout existing readers of scan results expect, with
  everything else RaadMap knows in elements of its own namespace.
- A line form (`-oG`), for `grep`, `awk` and `cut`: for each host a status line of its
  own, which line tools search to list the hosts that are up, and a second line with
  its ports and everything else. The brackets after the address hold the name you gave
  or the first name the address resolves back to.
- `-oA` for all four at once. Every format is written from the same finished results
  through one writer, so a fact in one is in the others.
- Cleaning of everything a scanned service sent, in every format: no control character
  or escape sequence reaches a terminal, and no such text can forge a line, a field, a
  port or an element. A backslash in such text is written as two, so every backslash
  in a value begins an escape RaadMap wrote and the value reads back exactly, and a
  long value is cut after a whole character or a whole escape, never inside one.
  Every line a command prints on the screen is cleaned the same way, the messages of
  the `vuln` and `vendor` commands included. A word of the command line that a message
  repeats is shown the same way by every command, with nothing left out of it. In every JSON form, the answers of
  `vuln lookup -json` and `vuln status -json` as the JSON lines of a scan, a character
  that does not print is written as an escape, and a reader of the JSON gets back the
  exact text.
- `--reason` for why each port is in its state, `-v` for full detail, and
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
  report, the JSON lines and the XML; every cut is counted, and every count a closing
  note gives is in the JSON lines and the XML as well.
- No vulnerability data in the repository or in the program: each user downloads it
  from its publisher.

#### Command line

- Help text and reference documentation generated from the program's own table of
  options, so both always agree with what the program accepts.
- RaadMap's own long options, and beside them the spellings people already type for a
  port scanner (`-p`, `-sV`, `-Pn`, `-T4`, `-oX`), each accepted only when RaadMap does
  what it asks for.
- Refusal, with the reason, of every recognised option RaadMap does not serve, in
  three kinds: not implemented yet, not available, and out of scope. Options whose
  purpose is to hide a scan from a network's defenders are out of scope and will not be
  added.
- `-A` with RaadMap's own meaning, and a note at the start of the run that says what
  it does not bring.
- No guessing: an unknown option stops the run with the nearest known name, a wrong
  value stops it with a working example, and options that cannot both be honoured are
  reported as a mistake.
- `-h` for every option grouped by topic, and `--version`.

#### Documentation

- [README.md](README.md), the front door.
- [docs/REFERENCE.md](docs/REFERENCE.md): every option, spelling, timing template and
  refusal, generated from the program's own table.
- [docs/OUTPUT.md](docs/OUTPUT.md): the four formats, field by field, with examples the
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

### Not in RaadMap yet

These are asked for often enough to say so here. Each is refused with a message, never
silently turned into something else: half-open scanning, UDP scanning, operating system
detection by network stack, and scripts.

[Unreleased]: https://github.com/cortextrace/raadmap/commits/main
