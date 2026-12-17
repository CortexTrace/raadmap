# RaadMap command reference

This page describes every option of the `raadmap` command: what it does, its default
and an example. The option lists, the table of spellings, the timing templates and the
list of what is refused are generated from the program's own option table and checked by
its tests, so this page cannot describe something the program does not do.

**Scan only systems you own or are authorised in writing to test.** Every example on
this page scans the machine it is run on, `127.0.0.1`, but for the local network
discoveries that name no target: those look at the networks the machine is attached to.

Contents: [Synopsis](#synopsis) · [How options are written](#how-options-are-written) ·
[Targets](#targets) · [Ports](#ports) · [Host discovery and names](#host-discovery-and-names) ·
[Scanning and service identification](#scanning-and-service-identification) ·
[Timing and speed](#timing-and-speed) · [Output](#output) · [Other](#other) ·
[Exit codes](#exit-codes) · [Accepted spellings](#accepted-spellings) ·
[What RaadMap refuses, and why](#what-raadmap-refuses-and-why) ·
[Moving from another scanner](#moving-from-another-scanner) · [Recipes](#recipes)

## Synopsis

```synopsis
raadmap [options] target [target ...]
raadmap --local-network [options] [target ...]
raadmap vuln <update|status|lookup> [flags]
raadmap vendor <update|status|lookup> [flags]
```

The second form finds the devices on the networks this machine is attached to and
needs no target; [Host discovery and names](#host-discovery-and-names) describes it.
The third keeps the local vulnerability index and is described in
[VULNERABILITIES.md](VULNERABILITIES.md). The fourth keeps the local copy of the
registry that names the maker of a hardware address and is described in
[VENDORS.md](VENDORS.md). Because `vuln` and `vendor` as the first word are those
commands, a host of either name is scanned with `--targets vuln` or
`--targets vendor`.

With no options, `raadmap 127.0.0.1` does this:

1. Checks that the host answers, by ordinary TCP connections to ports 22, 80, 443 and
   445 and, for a host on a network this machine is attached to, by its entry in the
   operating system's neighbour table. Run with the right to send packets of RaadMap's
   own making, it asks a target on no attached network with a SYN to each of those
   ports, an echo request, an ACK to port 80 and a timestamp request instead
   ([Discovery by packets RaadMap builds](#discovery-by-packets-raadmap-builds), "The default with the right").
2. Tries the 1000 most common TCP ports, at no more than 100 new connections a second.
3. Tries once more every port that gave no answer.
4. Identifies the service, product and version behind each open port.
5. Looks up the name the address resolves back to.
6. Gives each product its identifiers and, when a local vulnerability index has been
   built, checks its version against the published vulnerabilities in it. This reads
   files on this machine only.
7. Writes the readable report to standard output when the scan ends.

Everything RaadMap sends by default is something an ordinary client sends: a TCP
connection, a TLS handshake, a request such as `GET /`, an echo request, an empty
datagram. It never signs in, never changes data and needs no special privileges. Run
with the right to send packets of RaadMap's own making, host discovery of a target on
no attached network uses that right unasked ([Discovery by packets RaadMap builds](#discovery-by-packets-raadmap-builds), "The default with the right"),
and `--unprivileged` keeps it to connections. Every other exception has to be asked
for, and each needs that right: the half-open scan (`-sS`, [The half-open scan](#the-half-open-scan)); the
ACK, window and FIN-ACK scans (`-sA`, `-sW`, `-sM`), the SCTP INIT scan (`-sY`) and the
IP protocol scan (`-sO`) ([Scans of packets RaadMap builds](#scans-of-packets-raadmap-builds));
host discovery by ACK, SCTP INIT, timestamp or address mask request (`-PA`, `-PY`,
`-PP`, `-PM`) and the echo request to a target not on an attached network (`-PE`)
([Discovery by packets RaadMap builds](#discovery-by-packets-raadmap-builds)); and the
route trace (`--traceroute`, [Tracing the route](#tracing-the-route)).

## How options are written

**Long options** take one dash or two, and their value after a space or an equals sign.
These four mean the same:

```sh
raadmap -ports 80,443 127.0.0.1
raadmap --ports 80,443 127.0.0.1
raadmap -ports=80,443 127.0.0.1
raadmap --ports=80,443 127.0.0.1
```

**Letter forms** are the short spellings many people already type. RaadMap reads them
the way they are usually written:

| Form | Example | Meaning |
|---|---|---|
| A value joined to its letter | `-p80,443`, `-T4` | The same as `-p 80,443`, `-T 4` |
| Two letters that belong together | `-sV`, `-Pn`, `-oX scan.xml` | One option each |
| Scan letters run together | `-sTV` | `-sT` and `-sV` |
| Plain letters run together | `-vv`, `-n6`, `-Fv` | Each letter is an option; `-vv` is `-v` twice |
| A bare dash as a value | `-p-`, `-oX -`, `-iL -` | Every port; standard output; standard input |

**Order does not matter.** Targets and options may be mixed. An option that takes one
value keeps the last one given; options that build a list (`--targets`, `--exclude`, the
output options) keep them all. `--` ends the options: everything after it is a target.

**Times** are written with a unit, as in `500ms`, `2s`, `1m30s` or `2h`. A bare number is
seconds, so `30` is thirty seconds and `1.5` is one and a half.

**Mistakes are never guessed at.** An unknown option stops the run with the nearest
known name, and a wrong value stops it with a working example. Two options that cannot
both be honoured are reported as a mistake rather than one of them being dropped:

| These cannot be combined | Because |
|---|---|
| More than one of `-p`, `--top-ports`, `-F` | Each chooses the ports to scan |
| `-4` and `-6` | Each restricts the scan to one address family |
| `-Pn` and `-sn` | One skips host discovery, the other does nothing else |
| `-Pn` and `--local-network` | One skips host discovery, the other is host discovery |
| `-sn` or `--local-network`, and a choice of ports | Neither scans a port |
| `--open` and `--show-closed`, `--show-filtered` or `--show-all` | One reports open ports only |
| `-q` and `-v`, `-d` or `--stats-every` | `-q` prints nothing on standard error but errors |
| `--identify=false` and a depth or `-A` | A depth has nothing to apply to |
| `--min-rate` above an explicit `--rate` | The scan cannot keep to both |
| Two outputs to one file, or two to standard output | Each can carry one format |

An option that could have no effect in the run as given (for example `--discovery-ports`
with `-Pn`) is not an error, but RaadMap says so in a note before the scan starts.

## Targets

A target is one of these, and several may be given, as separate arguments or separated
by commas:

| Form | Example | Expands to |
|---|---|---|
| Host name | `localhost` | Every address the name has |
| IPv4 or IPv6 address | `127.0.0.1`, `::1` | That address |
| Range on the last octet | `127.0.0.1-4` | `127.0.0.1` to `127.0.0.4` |
| Full IPv4 range | `127.0.0.1-127.0.0.4` | The same |
| IPv6 range on the last group, in hexadecimal | `::1-a` | `::1` to `::a` |
| Full IPv6 range | `::1-::4` | `::1` to `::4` |
| CIDR block | `127.0.0.0/30`, `::1/128` | Every address in the block, first and last included |

The same address given twice is scanned once. RaadMap refuses to start when the
targets expand to more than `--max-targets` addresses, so a slip such as `/8` for `/28`
stops with a message instead of starting a very large scan.

A word that is none of these forms is taken for a host name and looked up. One that
cannot be a host name is refused first, with what is wrong with it, and nothing is
looked up: a word with a space, a colon or another character a name does not hold, a
name of more than 253 characters, or a part between two dots of more than 63. A name
is made of letters, digits, `-`, `_` and `.`; write an internationalised name in its
ASCII form (`xn--...`). The same holds for a name in an exclusion.

**List files** (`-iL`, `--exclude-file`) hold the same forms, separated by spaces, tabs,
commas or new lines. `#` starts a comment that runs to the end of its line. A file that
is not a list (it holds bytes that are not printable text, or a line longer than 64 KB)
is refused with the number of the offending line.

**Exclusions** (`--exclude`, `--exclude-file`) are addresses RaadMap never connects to,
whatever the targets say. They may be far larger than the scan: excluding a whole `/8`
costs nothing. A name in an exclusion that cannot be resolved stops the run, because an
exclusion that silently did nothing could let the scan reach a host you meant to
protect. The closing remarks say how many addresses were excluded.

**Address family.** Without `-4` or `-6` both families are used: an IPv6 address is
scanned without any option, and a name is scanned at every address it has.

<!-- generated: options-targets. Do not edit by hand: see internal/cli/reference_test.go -->
#### `--targets LIST`

Targets, separated by commas: host names, addresses, ranges (127.0.0.1-4, 127.0.0.1-127.0.0.4) and CIDR blocks, IPv4 or IPv6. Targets may also be given as plain arguments.

- Default: none
- Example: `raadmap --targets 127.0.0.1,::1`

#### `-iL FILE`, `--targets-file FILE`

Read more targets from FILE, separated by spaces, commas or new lines; "#" starts a comment. "-" reads standard input.

- Default: none
- Example: `raadmap -iL hosts.txt`

#### `--exclude LIST`

Never connect to these addresses, written like targets. A name that cannot be resolved stops the scan rather than being skipped.

- Default: none
- Example: `raadmap --exclude 127.0.0.2 127.0.0.0/30`

#### `--exclude-file FILE`, `--excludefile FILE`

Read addresses never to connect to from FILE, in the format of -targets-file.

- Default: none
- Example: `raadmap --exclude-file skip.txt 127.0.0.0/30`

#### `--max-targets N`

Refuse to start when the targets expand to more than N addresses, so a slip such as /8 for /28 stops with a message.

- Default: `65536`
- Example: `raadmap --max-targets 8 127.0.0.0/29`

#### `-6`, `--ipv6`

Use only IPv6: names resolve to their IPv6 addresses and an IPv4 target is refused. Without -4 or -6 both families are used, and an IPv6 address needs no option.

- Default: off
- Example: `raadmap -6 localhost`

#### `-4`, `--ipv4`

Use only IPv4: names resolve to their IPv4 addresses and an IPv6 target is refused.

- Default: off
- Example: `raadmap -4 localhost`

#### `-sL`, `--list-targets`

List the addresses the targets expand to and stop. Nothing is sent to any of them.

- Default: off
- Example: `raadmap -sL 127.0.0.0/30`
<!-- end generated: options-targets -->

## Ports

A port expression is a list of items separated by commas:

| Item | Example | Meaning |
|---|---|---|
| A port | `443` | That port |
| A range | `8000-8100` | Both ends included |
| An open-ended range | `-1024`, `60000-` | From port 1, or up to port 65535 |
| Every port | `-` or `all` | Ports 1 to 65535 |
| The most common ports | `top100`, `top1000`, `top25` | The N most common, for any N |
| Ports marked as TCP | `T:80,443` | TCP ports. The mark holds for its item and the items after it, until another mark |
| Ports marked as UDP | `U:53,161` | UDP ports, in the same way |

An item before any mark is for every kind of scan the run makes: `-p 53` with `-sU -sT`
scans port 53 over TCP and over UDP. A named set is the set of its transport, so
`top100` is the hundred most common TCP ports for the TCP scan and the hundred most
common UDP ports for the UDP scan.

A mark names ports for one transport, and the run must scan that transport: `-p U:53`
without `-sU` is refused, and so is `-sU -p T:22` without `-sT`, each with a message
that names the item and the option to add. A port is never scanned over a transport
you did not ask for, and never dropped without a word. An item marked as an SCTP port
(`S:9`) is refused: RaadMap does not scan SCTP.

**Which ports are "most common"** is RaadMap's own judgement. The first hundred are
ranked by how widely each service is deployed, beginning with the web, remote access,
mail, file sharing and databases; the next nine hundred are further registered services
and then the lowest-numbered system ports. `internal/ports/sets.go` gives the reason for
every port in the sets. The ranking is not taken from any other scanner's data.

**The most common UDP ports** are ranked in the same way, in `internal/ports/udp.go`:
naming, time and management first (DNS, NTP, SNMP, NetBIOS, multicast DNS, SSDP), then
tunnels, voice and file services, then the protocols of routers and industrial
equipment and the legacy services. Each of the first hundred is a port IANA registers
for the service named over UDP, or a default a product documents, with that reason
beside it. Past the hundred the list continues with the lowest-numbered ports. A UDP
scan with no port named tries the first hundred, a tenth of the TCP default, because a
UDP scan is slow (see "UDP scanning" below).

Ports are always tried in ascending order. Across several hosts RaadMap tries one port
on every host of a group before moving to the next port, so consecutive connections go
to different hosts.

<!-- generated: options-ports. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-p PORTS`, `--ports PORTS`

Ports to scan: numbers, ranges and named sets separated by commas (22,80,8000-8100). "-" or "all" is every port; "-1024" and "60000-" are open-ended ranges; top100, top1000 and topN are the N most common. "T:" before an item makes it and the items after it TCP ports and "U:" makes them UDP ports (U:53,161,T:22); an item before any such mark is for every kind of scan asked for.

- Default: `top1000 for TCP, top100 for UDP`
- Example: `raadmap -p 22,80,8000-8100 127.0.0.1`

#### `--top-ports N`

Scan the N most common ports, by RaadMap's own ranking, of each transport scanned.

- Default: none
- Example: `raadmap --top-ports 50 127.0.0.1`

#### `-F`, `--fast`

Scan the fast set: the 100 most common ports of each transport scanned.

- Default: off
- Example: `raadmap -F 127.0.0.1`

#### `--exclude-ports PORTS`

Never send to these ports, written like -ports. Host discovery leaves them alone too.

- Default: none
- Example: `raadmap -p 1-1024 --exclude-ports 25,110 127.0.0.1`

#### `-r`, `--in-order`

Take ports in ascending order. RaadMap always does; the option is accepted so existing command lines keep working.

- Default: `always on`
- Example: `raadmap -r 127.0.0.1`
<!-- end generated: options-ports -->

## Host discovery and names

Before scanning, RaadMap finds out which targets answer at all. It opens an ordinary
TCP connection to each discovery port of each target. A host that **accepts or refuses**
any of them is up: both are answers from the host itself. A host that answers none of
them is taken to be down and is not scanned, unless it is found on a network this
machine is attached to (below). A run with the right to send packets of RaadMap's own
making asks a target on no attached network in four other ways instead, when no method
of discovery is named ([Discovery by packets RaadMap builds](#discovery-by-packets-raadmap-builds),
"The default with the right").

- Discovery never costs a port its turn. If a discovery port is also on the list of
  ports to scan, what discovery saw is the port's result and it is not tried again.
- Discovery is left out when it would save nothing: when the scan itself tries no more
  ports on each host than discovery would. Discovery with an echo, timestamp or
  address mask request among its methods always runs, since the scan asks no port
  what those ask.
- A host elsewhere that answers nothing on the discovery ports, for example one behind
  a filter that drops them, looks down. `-Pn` scans such a host anyway, and the closing
  remarks remind you of that whenever a host gave no answer on those ports and was not
  scanned. A run that named the neighbour methods alone (`-PR`, `-PE`) connected to no
  port, and its remark says only what the hosts gave no answer to.
- A report from the network that an address cannot be reached is not an answer from the
  host, and does not make it up.

`-sn` stops after discovery and lists the hosts that are up.

### On a network this machine is attached to

A device on the same network as this machine cannot hide behind its filter. To be
spoken to at all it must answer address resolution, and the operating system keeps the
hardware address it learns in its neighbour table, which any program may read. So for
each target on an attached network, discovery also:

1. reads the neighbour table once its connection attempts have made the system resolve
   the address. A device whose hardware address the system resolved is up and is
   scanned, even when every one of its ports is filtered;
2. sends one echo request, where the system lets an unprivileged program send one:
   macOS always does, Linux does for the groups its administrator names in
   `net.ipv4.ping_group_range`. Where it does not, this step is left out and nothing
   is said.

A target elsewhere is found as before: by connection, or by the default with the
right to send packets of RaadMap's own making. For each host found on an
attached network the report gives its hardware address, the interface it was seen on
and how it was found, and closes with a table of the devices
([OUTPUT.md, section 6](OUTPUT.md#6-devices-on-the-local-network)). When the scan itself tries so few ports that
discovery is left out, the neighbour table is read after the scan instead.

When the neighbour table cannot be read, or rows of it are in a form RaadMap cannot
read, the scan goes on with what it has and says so, because a device may then be
missed: in a note on standard error at every verbosity (`-q` silences it), and in the
report itself, as a closing note of the readable report and a caveat of the run in the
JSON lines and the XML ([DISCOVERY.md](DISCOVERY.md), "Where it falls short").

**Naming the methods.** With none named, discovery does what is described above. Naming
any of them chooses them:

| Named | Discovery does |
|---|---|
| nothing | Connections to the default ports; then, on attached networks, the neighbour table and an echo request where allowed |
| `-PS` or `--discovery-ports` | The same, on the ports named |
| `-PR` | On attached networks only: one empty datagram to each address, then the neighbour table. No connection is made |
| `-PE` | On attached networks: one echo request to each address through the socket an unprivileged program may open, then the neighbour table; refused, with the reason, where the system does not allow that. To every other target: an echo request of RaadMap's own making, which needs the right to send one |
| `-PA`, `-PU`, `-PY`, `-PP`, `-PM` | The probes named, to every target ([Discovery by packets RaadMap builds](#discovery-by-packets-raadmap-builds)). No connection is made unless `-PS` is named too |
| Several of the above | Every method named, each to the targets it applies to; a host is up as soon as any of them is answered. A target that is not on an attached network is not in the neighbour table, and when `-PR` is the only method that would reach it a note names it |

`-PR` finds devices through the neighbour table, so a run that names it as its only
method refuses a target that is not on an attached network before it sends anything.
Named beside a method that reaches such a target (`-PS`, `-PE` or one of the probes
below) it accepts the target and sends it nothing itself: a note names the targets it
does not apply to. Neither `-PR` nor the unprivileged echo request is sent to this
machine's own addresses, and a note says so. The datagram of `-PR` is empty and
goes to the discard port (UDP 9, RFC 863); it is sent so that the system resolves the
address, and a device that answers it has also shown that it is there.

**`--local-network`** is discovery of the local network for its own sake: it finds the
devices and scans no port.

- With no target it covers every attached network in a range set aside for private use
  (RFC 1918), for link-local use (RFC 3927) or for unique local use (RFC 4193), less its
  network and broadcast addresses and this machine's own. A network of public addresses
  is never swept unless you name it; a note says which was left out.
- For IPv6 it sends one echo request to the all-nodes group (`ff02::1`, where echo
  requests are allowed) of each interface that carries one of those networks, or that
  you named with `-e`, and adds the IPv6 neighbours the system already knows. Only
  addresses on an attached network are added; the rest are left out and counted in a
  note, and never stop the run. `-4` sends no such request.
- With targets it looks for those addresses only, and each must be on an attached
  network.
- `--max-targets` bounds it like any scan, `--exclude` is honoured, and `-sL` lists what
  it would cover without sending anything.
- It makes `--discovery-passes` passes, two by default. Each pass sends an address that
  has not answered one datagram or one connection attempt, never both: an echo request
  (or, where those are not allowed, an empty datagram) on the first pass, a connection
  to one discovery port on the second, and so on in turn. Every one waits its turn in
  the rate limit of the scan. With `--discovery-passes 1` no connection is made.
- With no target, a discovery that comes upon no address at all is refused with exit
  status 2. A file it named for its results is open by then and holds no hosts, and the
  message says so; a run that named no file is told nothing about files. The message
  also says when the neighbour table could not be read, or was read in part, since
  that may be why nothing was found.

`-e NAME` (`--interface`) keeps all of this to the network of one interface. It chooses
where discovery looks; it does not route any connection.

An entry the neighbour table held from before the scan, for a device that gave no
answer during it, is reported as held from earlier (`neighbour-cache`) and does not
make the address up: the device was on the network recently and may have left.

Nothing in this section needs root, and nothing in it builds a packet by hand, but for
the echo request `-PE` sends a target elsewhere (next section). Sending address
resolution requests directly, which does need privileges, is not implemented. [DISCOVERY.md](DISCOVERY.md) explains the methods, what each
operating system allows, and where they fall short.

**Reverse names.** For each host that is up, RaadMap asks the operating system's
resolver which names the address resolves back to. `-n` asks for none and `-R` asks for
every target, up or not. Lookups run beside the scan and never delay it; each waits at
most `--reverse-timeout`, and after five timeouts in a row RaadMap stops asking, so a
resolver that does not answer cannot slow a large scan. A reverse name comes from
whoever controls the address's reverse zone, so it is treated as untrusted: only
well-formed host names are kept, at most eight an address.

**Which resolver is asked.** Names are resolved by the operating system's resolver,
with whatever it is set up to use: its DNS servers, its hosts file, its search list.
`--dns-servers LIST` asks the DNS servers you name instead, for every name of the run:
the host names among the targets and exclusions, and the reverse names. Each server is
an IP address (a server given by name is refused, since finding it would itself need a
resolver) and is asked on port 53, by datagram and, when an answer is too long for
one, over TCP. The servers are asked in the order given, the next one only when the one
before gave no usable answer; a server that says a name does not exist has answered.
A name is asked exactly as it is written: no search list is tried and no hosts file is
read, so `localhost` is whatever the named server says it is. `--system-dns` states the
default, and the two cannot be combined.

### Discovery by packets RaadMap builds

Some hosts filter connection attempts and answer other things. These options ask them
in other ways. Each sends every target one probe, to each port it names where it takes
ports, and a host is up when the host itself answers; a report from a router that the
host cannot be reached does not make it up.

| Option | Sends | The host is up when | Needs |
|---|---|---|---|
| `-PS[PORTS]` | A connection to each port, or a SYN in a run that already builds its own packets | A port accepts or refuses | Nothing of its own |
| `-PA[PORTS]` | A TCP segment that acknowledges data no connection sent (an ACK), to port 80 unless ports are named | Any port answers with a reset: an open and a closed port both do (RFC 9293, sections 3.10.7.1 and 3.10.7.2) | The right to send packets of RaadMap's own making |
| `-PU[PORTS]` | One datagram to each port, the request written for the port or an empty one, to port 33434 unless ports are named | A port answers, or the host reports that nothing listens on it | Nothing: an ordinary socket |
| `-PY[PORTS]` | An SCTP INIT, to port 80 unless ports are named | A port answers with an INIT-ACK or an ABORT (RFC 9260) | The right to send packets of RaadMap's own making |
| `-PE` | An ICMP echo request (ICMPv6 for an IPv6 target) | It answers with an echo reply (RFC 792, RFC 4443) | On attached networks, nothing (above); elsewhere, the right to send packets of RaadMap's own making |
| `-PP` | An ICMP timestamp request, IPv4 only | It answers with a timestamp reply (RFC 792) | The right to send packets of RaadMap's own making |
| `-PM` | An ICMP address mask request, IPv4 only | It answers with an address mask reply (RFC 950) | The right to send packets of RaadMap's own making |

- **Combining them.** Name as many as you like, in one option each (`-PA80,443 -PU53
  -PP`). All are sent, and the first answer makes the host up. When any of them is
  named, the connections to the discovery ports are made only if `-PS` or
  `--discovery-ports` is named as well.
- **The default with the right.** A run that
  names no method of discovery, no `--discovery-ports` and not `--unprivileged`, and
  has a target on no attached network that is not this machine's own, first checks
  whether it may open the sockets that send packets of its own making; that sends
  nothing. If it may, discovery sends every target a SYN to ports 22, 80, 443 and
  445, an echo request, an ACK to port 80 and a timestamp request (IPv4 only), in
  place of the connections to the discovery ports, so a host that answers any one of
  them is found: one that drops pings and passes port 443, or drops a SYN and passes
  an ACK. These probes are RaadMap's choice, not yours, so a scan of no more ports than
  discovery sends probes (seven, or eight when a scan of UDP ports alone adds its
  datagram) skips discovery and goes straight to its ports, as a run by connection does:
  a host that answers on a scanned port alone is scanned, never taken to be down. A target
  on an attached network is still found through the neighbour table as well. If it
  may not, as for an ordinary user, the run keeps the connections and says nothing.
- **A UDP scan.** A run that scans UDP ports and no TCP port, and names no method of
  discovery, adds a datagram to port 33434 to the connections by itself, so a host
  that answers on UDP and filters TCP is not taken to be down. A note says so.
- **IPv6.** IPv6 has no timestamp or address mask request (RFC 4443 defines neither),
  so `-PP` and `-PM` send an IPv6 target nothing; a note says so, and the host is found
  by the other methods named or not at all.
- **Pace.** Every probe waits its turn in the rate limit of the scan (`--rate`). A
  probe is sent once; a host that answers none is taken to be down, and `-Pn` scans it
  all the same.
- **What the report says.** With `--reason`, `Host is up:` names what the host
  answered when no port of the scan did (`a port answered an ACK with a reset`, `it
  answered a timestamp request`). The JSON lines carry it as `found_by` and
  `found_reason`, and the XML document as the `reason` of `status` and on
  `raad:hostdetail` ([OUTPUT.md, section 3](OUTPUT.md#3-json-lines)).
- **Without the right.** A run that names one of these and may not open the sockets
  stops before it sends anything, with exit code 1 and a message that names each
  option that needs them. `--unprivileged` refuses them at once, and so refuses `-PE`
  for a target not on an attached network.

<!-- generated: options-discovery. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-Pn`, `-P0`, `-PN`, `--skip-discovery`

Scan every target without first checking that it answers. Slower on empty address space, but finds hosts that answer on none of the discovery ports. Every target is reported up, as this option says; one that answered nothing is up because -Pn said so, and the report says that.

- Default: off
- Example: `raadmap -Pn 127.0.0.1`

#### `-sn`, `-sP`, `--discovery-only`

Find which hosts are up and stop: no port is scanned.

- Default: off
- Example: `raadmap -sn 127.0.0.0/30`

#### `--discovery-ports PORTS`

Ports host discovery connects to. A host that accepts or refuses a connection on any of them is up. Named, they keep discovery to these ports even in a run that may send packets of its own making, which otherwise asks a target on no attached network by echo, timestamp, a SYN to 443 and an ACK to 80.

- Default: `22,80,443,445`
- Example: `raadmap --discovery-ports 22,3389 127.0.0.0/30`

#### `-PS[PORTS]`

The same as -discovery-ports, with the list joined on (-PS22,443); alone it keeps the default ports. RaadMap completes each connection and closes it, unless the run sends packets of its own making for another option: it then sends a bare SYN and answers a SYN-ACK with a reset.

- Default: none
- Example: `raadmap -PS22,3389 127.0.0.0/30`

#### `-PA[PORTS]`

Find hosts by sending each port a TCP ACK (-PA80,443); alone it uses port 80. Every TCP port, open or closed, answers an ACK that belongs to no connection with a reset, so this finds a host whose filter drops connection attempts and lets such segments through. It needs the right to send packets of RaadMap's own making.

- Default: none
- Example: `raadmap -sn -PA80,443 127.0.0.1`

#### `-PU[PORTS]`

Find hosts by sending each UDP port a datagram (-PU53,161): the request written for the port, or an empty one; alone it uses port 33434, which IANA registers for tracing routes and almost nothing listens on. An answer, or a report from the host that nothing listens on the port, shows the host. It goes through an ordinary socket and needs no special privileges. A UDP scan with no method of discovery named adds it by itself.

- Default: none
- Example: `raadmap -sn -PU53,161 127.0.0.1`

#### `-PY[PORTS]`

Find hosts by sending each port an SCTP INIT (-PY3868); alone it uses port 80. An INIT-ACK or an ABORT shows the host. It needs the right to send packets of RaadMap's own making.

- Default: none
- Example: `raadmap -sn -PY 127.0.0.1`

#### `-PP`, `--discovery-timestamp`

Find hosts by an ICMP timestamp request, which some hosts that filter echo requests still answer. IPv4 only: IPv6 has no such request. It needs the right to send packets of RaadMap's own making.

- Default: off
- Example: `raadmap -sn -PP 127.0.0.1`

#### `-PM`, `--discovery-mask`

Find hosts by an ICMP address mask request (RFC 950). Few hosts answer one today; it finds the old and the oddly set up. IPv4 only. It needs the right to send packets of RaadMap's own making.

- Default: off
- Example: `raadmap -sn -PM 127.0.0.1`

#### `--local-network`

Find the devices on the networks this machine is directly attached to and stop: no port is scanned. With no target it covers every attached network in a private or link-local range and asks the IPv6 all-nodes group of each; targets narrow it to the addresses named. Each pass sends an address one datagram or one connection attempt, and the hardware address the operating system then resolves shows a device even when it filters every port. It needs no special privileges.

- Default: off
- Example: `raadmap --local-network 127.0.0.0/30`

#### `-PR`, `--discovery-neighbours`

Find hosts on attached networks through the neighbour table: each address is sent one empty datagram, and the hardware address the operating system then resolves shows the device. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option the table is still read, after the connection attempts.

- Default: off
- Example: `raadmap -sn -PR 127.0.0.1`

#### `-PE`, `--discovery-echo`

Find hosts by an ICMP echo request. To a host on an attached network it is sent through the socket an unprivileged program may open, and refused, with the reason, where the system does not allow that; to any other target it is a packet of RaadMap's own making, which needs the right to send those. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option an echo request is still sent to hosts on attached networks where the system allows it, after the connection attempts.

- Default: off
- Example: `raadmap -sn -PE 127.0.0.1`

#### `-e NAME`, `--interface NAME`

Keep local network discovery to the network of the interface NAME, as the system names it: en0 or eth0, say, and lo0 or lo for the loopback interface. It chooses where discovery looks, not how a connection travels: the operating system routes each one.

- Default: `every attached network`
- Example: `raadmap --local-network -e lo0 127.0.0.1`

#### `--discovery-passes N`

How many times local network discovery goes over the addresses that have not answered. Each pass sends an address one datagram or one connection attempt.

- Default: `1; 2 with -PR, -PE or -local-network`
- Example: `raadmap --local-network --discovery-passes 3 127.0.0.0/30`

#### `-n`, `--no-reverse`

Never look up the names addresses resolve back to.

- Default: off
- Example: `raadmap -n 127.0.0.1`

#### `-R`, `--reverse-always`

Look up the name of every target address, not only of hosts that are up.

- Default: off
- Example: `raadmap -R 127.0.0.0/30`

#### `--system-dns`

Resolve names with the operating system's resolver. This is the default; the option states it, and cannot be combined with -dns-servers.

- Default: `on`
- Example: `raadmap --system-dns localhost`

#### `--dns-servers LIST`

Resolve names through these DNS servers instead of the operating system's resolver: the host names given as targets and exclusions, and the names addresses resolve back to. LIST is one or more IP addresses separated by commas; each server is asked on port 53, and the next one only when the one before gave no usable answer. A name is asked exactly as it is written: no search list is tried and no hosts file is read, because both belong to the operating system's resolver.

- Default: none
- Example: `raadmap --dns-servers 127.0.0.1 localhost`

#### `--reverse-timeout TIME`

Longest wait for one reverse name lookup.

- Default: `2s`
- Example: `raadmap --reverse-timeout 500ms 127.0.0.1`
<!-- end generated: options-discovery -->

## Scanning and service identification

RaadMap scans TCP ports by opening an ordinary connection to each, unless the
half-open scan (`-sS`) is asked for, and UDP ports (`-sU`) by sending each one datagram
through an ordinary socket. Neither the scan by connection nor the UDP scan needs
special privileges. "UDP scanning" below describes the UDP scan and "The half-open
scan" the half-open one. In a scan by connection every TCP port ends in one of three
states, each with the reason it was given:

| State | Reason | What happened |
|---|---|---|
| `open` | `connected` | The connection was accepted |
| `closed` | `refused` | The host refused the connection |
| `filtered` | `no-answer` | Nothing answered within `--timeout`, on any try |
| `filtered` | `unreachable` | The network reported the address or port unreachable |

Only a port that gave no answer is tried again (`--retries`). A refusal or an
unreachable report is an answer and settles the port at once.

A port that this machine could not test (it ran out of sockets or local ports) is put in
no state. RaadMap waits and tries it again; if it still cannot be tested it is counted
as untested and the closing remarks say so. It is never reported as filtered, which would blame
the target for a shortage on your side.

### UDP scanning

`-sU` (or `--udp`) scans UDP ports. Given alone it scans no TCP port; `-sU -sT` scans
both in one run, at the one rate, and a host is up as soon as a port of either
answers. With no `-p` the 100 most common UDP ports are scanned.

UDP has no handshake to complete, so a UDP port is asked by sending it one datagram
and reading what comes back. Every UDP port ends in one of four states:

| State | Reason | What happened |
|---|---|---|
| `open` | `udp-response` | The port answered the request it was sent |
| `closed` | `port-unreachable` | The host reported that nothing listens on the port, with the ICMP message "port unreachable" |
| `filtered` | `unreachable` | A host or router reported that the port cannot be reached for another reason: the host or network is unreachable, or a filter is set to say it refuses |
| `open\|filtered` | `no-answer` | Nothing came back, on any try. The port is open and its service had nothing to say to the request, or a filter dropped the request without a word; silence is what both look like, and the scan does not guess |

**Host discovery.** Before it scans more than four ports of a host, RaadMap looks
whether the host is there, by TCP connections to the discovery ports and the methods of
local network discovery (see "Host discovery and names"). A scan of UDP ports alone
that names no method of discovery also sends each target a datagram to port 33434, as
`-PU` does, so a host that answers on UDP and filters TCP is found. A host that answers
none of it is not scanned, over UDP either: name the methods that reach it (`-PU53`,
`-PP`), or scan it with `-Pn`.

**What is sent.** Most UDP services answer only a request in their own protocol, so
RaadMap sends each port the request its number suggests. Each is the first request an
ordinary client of the protocol sends; none signs in and none changes anything.

| Port | Service | Request |
|---|---|---|
| 53 | DNS | The question `version.bind`, type TXT, class CH (RFC 1035, RFC 4892) |
| 69 | TFTP | A read request for a file that cannot exist, which a server answers with an error packet and no transfer (RFC 1350) |
| 88 | Kerberos | A request for a ticket for a user of a realm that cannot exist, which a key distribution centre answers with an error (RFC 4120) |
| 123 | NTP | A client's request for the time (RFC 5905) |
| 137 | NetBIOS name service | A node status request for the name `*` (RFC 1002) |
| 161 | SNMP | A read of the system description and object identifier with the community `public`, as SNMPv2c; on a retry the SNMPv3 discovery message, then the same read as SNMPv1 (RFC 3416, RFC 3414, RFC 1157) |
| 389 | LDAP | The LDAP ping of an Active Directory domain controller, then a read of the directory's root DSE; no sign-in ([MS-ADTS] 6.3.3, RFC 4511) |
| 464 | Kerberos password change | A password-change request with no ticket and no password, which the server answers with an error naming its realm (RFC 3244) |
| 500, 4500 | IKE | The first message of an IKEv2 exchange; the second is never sent, so no session is set up (RFC 7296) |
| 1900 | SSDP | A search for the root device, sent to the device alone and not to the multicast group (UPnP Device Architecture 2.0) |
| 3478 | STUN | A Binding request (RFC 8489) |
| 5353 | Multicast DNS | The question "which services do you offer", sent to the device alone (RFC 6762, RFC 6763) |
| 11211 | memcached | The `version` command in memcached's UDP frame |
| any other | | A datagram with nothing in it |

A port that several requests are written for is sent the first on the first try and
the next on each retry, so a service deaf to one is asked with another. Three services
get no request of their own, on purpose. A DHCP server (ports 67 and 68) is sent only
the empty datagram: a DHCP request is a broadcast that every machine on the network
receives, and RaadMap does not disturb a network to scan one host. A syslog collector
(port 514) only listens and answers nothing, so it reads `open|filtered` whatever is
sent. A RADIUS server (ports 1812 and 1645) is sent only the empty datagram: the one
question its protocol defines for asking whether a server is alive must be signed with
a secret the server shares with its clients, and no real server is set up without one.
RaadMap has none and guesses none, so that question would only add a packet that no
server answers; a RADIUS port reads `open|filtered` as well.

A service that runs on a port other than its usual one is sent the empty datagram.
When services are identified (`-sV`, the default), such a port that stays silent, or
answers only the empty datagram, is then asked in three protocols often found away
from their usual ports, one request at a time: the SNMPv3 discovery message, which
carries no community and no user, the DNS question above and the STUN Binding request.
An answer in one of them opens the port and names the service, and the port is then
sent that protocol's other requests and nothing more. The ports industrial and
building controllers use over UDP are never asked this way unless
`--probe-fragile-ports` is given ([RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) lists them),
and a host with more than 25 silent UDP ports is not asked at all: its silence is a
filter's, not a service's. Each of these requests waits the whole `--timeout` and keeps
the host's pace.

**Identification** needs no further request in most cases: the answer that shows a
UDP port open is matched against the fingerprint database, and names the product and
version where the answer states them (a DNS server's answer to `version.bind`, a STUN
server's software attribute, an SNMP agent's object identifier). `--identify=false`
reports open ports only. A product found this way is matched against the vulnerability
index as any other.

**What is listed.** Open ports are listed. Closed, filtered and `open|filtered` ports
are counted in the `Not shown:` line, as for TCP, with two additions. `--show-closed`
and `--show-filtered` list them, and `--show-filtered` covers `open|filtered` ports
too. And when a host has reported closed ports and at most 25 of its ports stayed
silent, those silent ports are listed without being asked for: on a host that says
which ports are closed, the few that say nothing are the ones most likely to have a
service behind them. `--open` leaves them out.

**Pace.** Hosts limit how many ICMP error messages they send (RFC 1812 section 4.3.2.8
asks routers to; RFC 4443 section 2.4 requires it of every IPv6 node), often to one a
second. A host that has used up its allowance is silent about its closed ports, which
then look `open|filtered`. RaadMap reads the limit from the replies: when a port that
was silent on one try is reported closed, or unreachable, on a later one, the host was
holding its errors back. From then on the datagrams to that host are spaced out, by as
much as the replies show the host keeps up with and at most 1.1 seconds, and its silent
ports are tried again for as long as each round turns more of them into closed ports, up
to ten rounds past `--retries`. With the adaptive wait asked for
(`--initial-rtt-timeout` or `--min-rtt-timeout`), two more rules apply. A report on a
later try counts as held back only when it came within three quarters of the wait the
earlier silent try had: a report that comes about as late as that wait, or later, was
slow, not held back, and does not slow the host. And shortened tries can all be over
before a host's allowance refills, so that no report is ever seen late; a host whose
silent ports had shortened tries is therefore asked about up to 64 of them once more, a
rest of 1.1 seconds (less under `--min-rate`) after its latest report, before any is
called `open|filtered`. A report then shows the limit; silence shows there was none to
find. A host is not asked again this way when one of its tries of the whole `--timeout`
was itself sent such a rest after its latest report and drew nothing: that silence
already shows there is no limit to find. Hosts that do not limit their errors are scanned at the rate you asked for.
`--rate` still bounds everything the run sends, and `--min-rate N` also bounds the
slow-down: the datagrams to one host are then never more than one Nth of a second apart,
at the price that closed ports of a host with a tighter limit are reported
`open|filtered`. [PERFORMANCE.md](PERFORMANCE.md) has the figures.

**How the operating system reports a closed port.** RaadMap asks through a socket
connected to the one port it sends to, and the operating system hands that socket the
host's "port unreachable" message as the error "connection refused" on the next read.

- **Linux.** RaadMap also sets the socket option `IP_RECVERR` (`ip(7)`), which makes
  the system pass on every ICMP "destination unreachable" message, the ones from
  routers included. In our laboratory a host that dropped UDP was reported
  `open|filtered`, and hosts set to reject it with "administratively prohibited",
  "host unreachable", "network unreachable" and "protocol unreachable" were each
  reported `filtered`.
- **macOS and the BSD systems.** A connected socket is told of a port reported
  unreachable, which is what `closed` needs; this is tested on macOS against the
  loopback address. Which other ICMP messages these systems pass to an unprivileged
  socket we could not produce in our laboratory, so RaadMap reads whatever error the
  system reports: an unreachable host or network is `filtered`, and a message the
  system keeps to itself leaves the port `open|filtered`.
- **Windows.** The system reports the same message as "connection reset" on a
  datagram socket, which RaadMap reads as `closed`. This is from Microsoft's
  documentation of `recv`; RaadMap is built for Windows but its UDP scan has not been
  run there.

TFTP is the one request whose answer comes from another port than the one asked (RFC
1350 section 4), which a connected socket would not hear. It is asked through an
unconnected socket. On Linux that socket is told of a closed port too. On the other
systems it is not, so a silent TFTP port is asked once more through a connected socket
to learn whether it is closed.

**Identification** follows for every open TCP port: RaadMap waits for a greeting, sends the
requests registered for the port number, attempts a TLS handshake, and asks what a
normal client would ask (`GET /` and the like), then matches the answers against its
fingerprint database. [DATABASE.md](DATABASE.md) lists the probes and the specification
each follows. Identification runs beside the scan, so a slow service never delays the
ports still to be tried.

**Capability questions.** A mail or file transfer server that greets is asked, on the
connection its greeting arrived on, the one question its protocol defines for learning
what a server supports: `EHLO` for SMTP, `FEAT` for FTP, `CAPA` for POP3 and
`CAPABILITY` for IMAP. RaadMap then says the protocol's goodbye. Every ordinary client
of these protocols sends the same question first; none needs a sign-in and none changes
anything on the server. The reply is where the report's extra information for such a
port comes from (whether STARTTLS is offered, the sign-in mechanisms, the message size
limit). A mail server's log shows the question, for example as `ehlo=1 quit=1`.
`--no-capability-questions` switches them off: the greeting is recorded as it arrived,
nothing is sent on its connection, and that extra information is not reported. The
questions are on by default.

There are three depths:

| Depth | Chosen with | What it does |
|---|---|---|
| `light` | `--depth light`, `--version-light`, `--version-intensity 0` to `2` | As `standard`, but at most 5 seconds a port |
| `standard` | the default, `--version-intensity 3` to `8` | Stops at the first fingerprint that matches, within the timing template's port budget |
| `full` | `--depth full`, `--version-all`, `--version-intensity 9`, `-A` | Sends every probe to every open port, so a later answer can add a version an earlier one lacked; at least 60 seconds a port |

At every depth the greeting and the probes registered for the port number run in full.
`--port-budget` sets the time for one port directly and overrides the depth's own.

**Watching identification.** `--version-trace` prints on standard error, as it
happens, every request identification sends to an open port and every answer it
reads: the probe, the address, the number of bytes and the first 64 of them. A byte
that does not print is written as an escape (`\r`, `\n`, `\x1b`), as in the evidence of
a report, so nothing a service sends can act on your terminal. It is the way to see
what a service was asked and what it said when an identification is not the one you
expected. It needs no `-v`, and cannot be combined with `-q` or `--identify=false`.

`-A` turns on every kind of detail RaadMap has: the `full` depth and the reason for
each state in the readable report. An explicit `--depth` or `--port-budget` given with it
still wins. Because people who know `-A` from another tool may expect more of it, the run
starts with a note that says what it brings here and what it does not.

<!-- generated: options-identify. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-sT`, `--connect`

Scan TCP ports by opening an ordinary connection to each, which needs no special privileges. It is what RaadMap does when no kind of scan is named; give it beside -sU to scan TCP and UDP ports in one run.

- Default: `on, unless another TCP scan is named, or -sU, -sY or -sO without one`
- Example: `raadmap -sT 127.0.0.1`

#### `-sS`, `--syn`

Scan TCP ports half-open: send each port the first segment of a connection (a SYN) and read the answer, without completing the connection. A SYN-ACK means open, and RaadMap answers it with a reset so the port keeps nothing waiting; a reset means closed; no answer after the retries, or an ICMP unreachable report, means filtered. Host discovery by port sends a SYN too. It needs the right to send and read packets of RaadMap's own making: root, or on Linux the capability to open raw sockets. Without it RaadMap stops before sending anything and says what is needed; it never falls back to another kind of scan. Services are identified afterwards by ordinary connection, as always. Give it beside -sU to scan TCP ports half-open and UDP ports in one run. It is not offered on Windows.

- Default: off
- Example: `raadmap -sS -p 22,80,443 127.0.0.1`

#### `-sA`, `--ack`

Send each TCP port a segment that acknowledges data no connection sent (an ACK) and read the answer. Every TCP port, open or closed, answers it with a reset, so this scan does not say which ports are open: it says which ones a filter lets through. A reset makes the port unfiltered; no answer, or an ICMP unreachable report, makes it filtered. It is for mapping a firewall's rules. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap -sA -p 22,80,443 127.0.0.1`

#### `-sW`, `--window`

Send the ACK of -sA and read the receive window of the reset that answers. A few systems offer a window in the reset of a listening port and none in that of a closed one, and there a window makes the port open and none closed. Most systems offer none in either, and on them every port this scan reaches reads closed: trust it only where a known open port reads open. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap -sW -p 22,80,443 127.0.0.1`

#### `-sM`, `--fin-ack`

Send each TCP port a segment with FIN and ACK set. RFC 9293 has every port answer it with a reset, and most systems do, so on them every port reads closed; some systems derived from BSD drop it at a listening port instead, and there a port that does not answer is left between open and filtered. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap -sM -p 22,80,443 127.0.0.1`

#### `-sY`, `--sctp`

Scan SCTP ports by sending each an INIT, the first chunk of an association, and reading the answer (RFC 9260): an INIT-ACK means open, an ABORT closed, no answer after the retries or an ICMP unreachable report filtered. The port keeps no state for an INIT it answers, so nothing more is sent. Without -p it scans every port IANA registers for SCTP; S: marks SCTP ports in -p. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap -sY -p 2905,3868 127.0.0.1`

#### `-sO`, `--ip-protocols`

Find which protocols on top of IP a host speaks, by protocol number. ICMP, TCP, UDP and SCTP are sent a message the host answers when it speaks the protocol; every other protocol a packet with nothing in it. A protocol is open when the host answers in it, closed when the host reports it unreachable, filtered on another unreachable report, and left between open and filtered when nothing comes back. Without -p, or beside another kind of scan, it tries all 256 numbers; given alone, -p names protocol numbers from 0 to 255. Each is named from the IANA registry. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap -sO -p 1,6,17,132 127.0.0.1`

#### `--traceroute`

After the scan, trace the route to each host that is up, hop by hop: a probe leaves with a time to live of one, then two and so on, each router where it runs out answers, and the host itself answers last. The probe is one the scan learnt the host answers, sent as it was answered: a SYN to a TCP port that answered one, an ACK or a FIN with ACK to a port that answered only that, an INIT to an SCTP port, a datagram to a closed UDP port, an echo request, the probe that found the host, or else a datagram to port 33434. Every report format shows the route. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.

- Default: off
- Example: `raadmap --traceroute -p 22,80 127.0.0.1`

#### `-sU`, `--udp`

Scan UDP ports, with ordinary sockets that need no special privileges. Each port is sent one request in the protocol its number suggests: it is open when it answers, closed when the host reports that nothing listens there, filtered when the network reports it unreachable, and left between open and filtered when nothing comes back, because silence is what both look like. With identification on, a silent port no request is written for is then asked in three protocols often found away from their usual ports (SNMPv3 discovery, DNS and STUN), one request at a time. Without -p the 100 most common UDP ports are scanned. Given alone it scans no TCP port; add -sT or -sS for both.

- Default: off
- Example: `raadmap -sU -p 53,123,161 127.0.0.1`

#### `-sV`, `--identify`

Identify the service, product and version behind each open port; -identify=false reports open ports only.

- Default: `on`
- Example: `raadmap -sV -p 22,80,443 127.0.0.1`

#### `--depth DEPTH`

How far identification goes on each port: light (at most 5s a port), standard (stop at the first match) or full (send every probe, so a later answer can add a version an earlier one lacked).

- Default: `standard`
- Example: `raadmap --depth full -p 22,80,443 127.0.0.1`

#### `--version-light`

The same as -depth light.

- Default: off
- Example: `raadmap --version-light 127.0.0.1`

#### `--version-all`

The same as -depth full.

- Default: off
- Example: `raadmap --version-all -p 80,443 127.0.0.1`

#### `--version-intensity 0-9`

Depth on the 0 to 9 scale other tools use. RaadMap has three depths: 0 to 2 is light, 3 to 8 standard and 9 full.

- Default: none
- Example: `raadmap --version-intensity 2 127.0.0.1`

#### `-A`, `--all-detail`

Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port's state. It does not add operating system detection by network stack or scripts, which RaadMap does not have, or route tracing, which is asked for with --traceroute.

- Default: off
- Example: `raadmap -A -p 22,80,443 127.0.0.1`

#### `--no-capability-questions`

Send nothing on a connection a server opened with a greeting. By default a mail or file transfer server that greets is asked the one question its protocol defines for learning what it supports (EHLO for SMTP, FEAT for FTP, CAPA for POP3, CAPABILITY for IMAP) and is then told goodbye; none of the four needs a sign-in or changes anything on the server. With this option the greeting alone is recorded, and the extra information read from the reply is not reported.

- Default: off
- Example: `raadmap --no-capability-questions -p 21,25,110,143 127.0.0.1`

#### `--probe-fragile-ports`

Send every probe to the ports industrial controllers and raw printers use (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, printing 9100 to 9107, BACnet/IP 47808 over UDP and the others listed in RESPONSIBLE_USE.md). By default such a port is only waited on for a greeting and asked in its own protocol, and such a UDP port is sent only its own requests, because a controller may stop on a request written for another protocol and a printer prints whatever arrives. Use it only where the devices are known to tolerate it.

- Default: off
- Example: `raadmap --probe-fragile-ports -p 502 127.0.0.1`

#### `--version-trace`

Show on standard error, as it happens, every request identification sends to an open port and the answer it reads: the probe, the number of bytes and the first 64 of them, with every byte that does not print written as an escape. It shows what a service was asked and what it said when an identification is not the one expected.

- Default: off
- Example: `raadmap --version-trace -p 22 127.0.0.1`

#### `--user-agent TEXT`

User-Agent sent with HTTP probes.

- Default: `RaadMap/<version> (+https://github.com/CortexTrace/raadmap)`
- Example: `raadmap --user-agent lab-scan/1.0 127.0.0.1`

#### `--db DIR`

Load fingerprints from the directory DIR instead of the database built into the program.

- Default: none
- Example: `raadmap --db ./fingerprints 127.0.0.1`

#### `--unprivileged`

Run without special privileges. RaadMap does unless something that sends packets of its own making is asked for (-sS, -sA, -sW, -sM, -sY, -sO, -PA, -PY, -PP, -PM, -PE to a target not on an attached network, --traceroute), so the option changes nothing by itself; given together with one of those it is a contradiction and is refused.

- Default: `on`
- Example: `raadmap --unprivileged 127.0.0.1`
<!-- end generated: options-identify -->

### The half-open scan

`-sS` (`--syn`) scans without completing a connection. To each port RaadMap sends the
first segment a client sends to open one, a SYN, and reads what comes back:

| The port answers | State | Reason in the report |
|---|---|---|
| A SYN-ACK: it accepts | `open` | `syn-ack` |
| A reset: nothing listens there | `closed` | `reset` |
| An ICMP message that the destination is unreachable, from the host or a router | `filtered` | `unreachable` |
| Nothing, after every retry | `filtered` | `no-answer` |

**What happens to an open port.** A port that answered SYN-ACK has set a connection
half up and would keep it, sending its SYN-ACK again, until it gave up. RaadMap sends
it a reset at once, so the port keeps nothing waiting. The operating system of the
scanning machine usually sends a reset of its own as well, because the SYN-ACK belongs
to no connection it knows, but RaadMap does not rely on that: a system set to stay
silent, or a local packet filter, would otherwise leave the target holding the
half-open connection. The second reset is harmless: it arrives for a connection that
is already gone.

**What stays the same.** The rate, the adaptive pace, `--retries`, `--retry-sample`,
`--host-timeout` and the host groups apply as they do to a scan by connection, and the
default pace is as gentle: 100 new probes a second. A reset or an unreachable report
is an answer and is never retried. Host discovery by port sends a SYN to each
discovery port in place of a connection; the neighbour table and the echo request are
unchanged. Open ports are identified afterwards (`-sV`) by ordinary connection.

**How a reply is told from other traffic.** Every probe leaves from one local port
that RaadMap sets aside for the run, with a sequence number computed from the address
and port probed and a secret of the run. A reply counts only when it comes from that
address and port to that local port and acknowledges that number, so a stray packet
cannot open or close a port in the report.

**What it needs.** The program builds these segments itself, which an operating system
lets only a privileged program do:

| System | What `-sS` needs | How replies are read |
|---|---|---|
| Linux | root, or the capability `CAP_NET_RAW` on the program | From the raw socket the probes are sent on |
| macOS, FreeBSD, NetBSD, OpenBSD, DragonFly BSD | root | From the packet filter device, `/dev/bpf`, on the interface the probes leave by |
| Windows | Not offered: reading the replies needs a capture driver, and RaadMap ships none | |

RaadMap finds out whether it has the right by opening the sockets, before it opens a
results file or sends anything. When it has not, it stops with exit code 1 and a
message that names what is missing. It never falls back to a scan by connection: use
`-sT`, or leave the option out, to ask for one. On Linux the capability can be given
to the program once, with `sudo setcap cap_net_raw+ep ./raadmap`, so that it need not
run as root afterwards. On macOS and the BSD family, run the scan itself as root:
`sudo ./raadmap -sS -p 22,80,443 127.0.0.1`.

The half-open scan has been run on Linux, against the machine's own addresses and
across a network of containers, where it agreed port for port with the scan by
connection. On macOS its parts are tested (the segments it builds, the reading of the
packet filter device's buffers) and the scan as a whole awaits a run as root; on the
BSD family it is compiled and has not yet been run.

**When the two kinds of scan can differ.** They read the same facts and agree almost
always. One case differs by design: a filter that answers a SYN with the ICMP message
for an unreachable port. The operating system reports that to a connecting program as
a refusal, so the scan by connection says `closed`; the half-open scan sees the ICMP
message itself and says `filtered`, with the reason `unreachable`. That is deliberate:
a host answers a SYN to a closed TCP port with a reset, never with that message, so the
message comes from a filter speaking for the host, and the port behind the filter is
not known to be closed.

### Scans of packets RaadMap builds

Five more scans build their own packets, as the half-open scan does, and need the same
right to send them (the table in [The half-open scan](#the-half-open-scan)). Without it
the run stops before it sends anything, with exit code 1 and a message that names every
option that needs it; it never falls back to another kind of scan. One TCP scan is used
at a time (`-sT`, `-sS`, `-sA`, `-sW` or `-sM`), and any of them can be given beside
`-sU`, `-sY` and `-sO`. Host discovery by port sends a SYN in all of them, and services
are identified afterwards by ordinary connection, as after `-sS`.

**The ACK scan** (`-sA`, `--ack`) sends each TCP port a segment that acknowledges data
no connection sent. RFC 9293 has a port answer such a segment with a reset whether
something listens there or not (sections 3.10.7.1 and 3.10.7.2), so the scan cannot
say which ports are open. It says which ones a filter lets through:

| The port answers | State | Reason |
|---|---|---|
| A reset | `unfiltered` | `reset` |
| An ICMP message that the destination is unreachable | `filtered` | `unreachable` |
| Nothing, after every retry | `filtered` | `no-answer` |

Read `unfiltered` as "the probe got through and something answered for the port". A
filter that keeps track of connections drops such a segment, because it belongs to none,
and so shows as `filtered`; a filter that judges each packet on its own lets it through.
A filter that answers with resets on a host's behalf makes its ports look `unfiltered`.

**The window scan** (`-sW`, `--window`) sends the same segment and reads the receive
window of the reset that comes back. RFC 9293 sets no window for a reset. Most systems
offer none, and every port of theirs then reads `closed`; a few offer a window when the
port listens, and there a port with a window is `open` (reason `reset-window`) and one
without is `closed` (reason `reset`). Silence and unreachable reports are `filtered`, as
for the ACK scan. Treat what it reports as a lead to confirm with `-sS` or `-sT`: on a
system of the first kind it misses every open port, and a system that offered a window
on every reset would make every port look open.

**The FIN-ACK scan** (`-sM`, `--fin-ack`) sends each TCP port a segment with FIN and ACK
set. RFC 9293 has every port answer it with a reset, and most systems do, so on them
every port reads `closed` (reason `reset`). Some systems derived from BSD drop it at a
listening port instead; there a port that stays silent is `open|filtered` (reason
`no-answer`), since a filter that drops the segment looks the same. An unreachable
report is `filtered`. In our laboratory Linux answered every port with a reset, and a
port behind a filter that dropped the segment read `open|filtered`.

**What these three list.** Their answer is a map of a filter rather than a list of open
ports, so for each host they list, without being asked, the ports that stand out: those
in any state but the host's most common one, when 25 or fewer ports are in it. The most
common state is counted in `Not shown:`. A host whose every port is in one state lists
none and says so in one line. `--open` lists only open ports, `--show-closed` lists the
closed and `unfiltered` ports and `--show-filtered` the `filtered` and `open|filtered`
ones.

**The SCTP INIT scan** (`-sY`, `--sctp`) sends each SCTP port the first chunk of an
association, an INIT, and reads the answer (RFC 9260). RaadMap never sends the chunk
that would follow, so no association is set up, and a port keeps no state for an INIT
it answers: it puts what it would need into the cookie of its INIT-ACK instead (RFC 9260,
section 5.1).

| The port answers | State | Reason |
|---|---|---|
| An INIT-ACK | `open` | `init-ack` |
| An ABORT | `closed` | `abort` |
| An ICMP message that the destination is unreachable | `filtered` | `unreachable` |
| Nothing, after every retry | `filtered` | `no-answer` |

Given alone, `-sY` reads `-p` as SCTP ports. Beside another scan, mark SCTP ports with
`S:` in `-p` (`-p T:80,S:3868`). Without `-p` it scans every port IANA registers for
SCTP. Each packet carries the CRC32c checksum RFC 9260 requires (appendix A). The
service of an open SCTP port is the one the IANA registry assigns the port for SCTP,
marked as a guess: RaadMap does not identify a service over SCTP.

**The IP protocol scan** (`-sO`, `--ip-protocols`) finds which protocols on top of IP a
host speaks, by protocol number. ICMP is sent an echo request (ICMPv6 for an IPv6
target), TCP an ACK, UDP an empty datagram to port 33434 and SCTP an INIT; every other
protocol is sent a packet with nothing in it.

| The host | State | Reason |
|---|---|---|
| Answers in the protocol | `open` | `protocol-response` |
| Reports UDP's port unreachable, for UDP: only a host that speaks UDP says that | `open` | `port-unreachable` |
| Reports the protocol unreachable (ICMP code 2, RFC 792; in IPv6 a parameter problem about an unrecognised next header, RFC 4443) | `closed` | `protocol-unreachable` |
| Another unreachable report, from the host or a router | `filtered` | `unreachable` |
| Nothing, after every retry | `open\|filtered` | `no-answer` |

Most protocols a host speaks have nothing to say to an empty packet and drop it, so
`open|filtered` means "spoken, or filtered", and a host speaking GRE or ESP usually reads
that way. Given alone, `-sO` reads `-p` as protocol numbers, 0 to 255 (`-sO -p 1,6,17`);
without `-p`, or beside another kind of scan, it tries all 256, with a note. Each number
is named from RaadMap's copy of the IANA registry of protocol numbers. The scan lists
the protocols that stand out, as the three TCP scans above do.

A host limits how many of its unreachable reports it sends, as it does for UDP (RFC
1812, section 4.3.2.8); Linux, by default, sends about one a second to each address.
The scan reads the limit from the replies and slows to it exactly as the UDP scan does
("Pace" in [UDP scanning](#udp-scanning)), sharing one pace with the UDP ports of the
same host, so that every protocol the host does not speak is reported `closed` rather
than `open|filtered`. All 256 numbers against a Linux host took about four and a half
minutes in our laboratory; `--min-rate` trades that time against certainty, as for UDP.

On IPv6 a probe of a protocol other than ICMPv6, TCP, UDP and SCTP leaves by a raw socket
of that protocol, and while it is open the scanning machine's own system does not
report that protocol unreachable. A scan of this machine's own IPv6 address may
therefore read such protocols `open|filtered`; a scan of another host is not affected.

### Tracing the route

`--traceroute` traces the route to each host that is up, once its ports are scanned, or
once discovery is done in a run that scans no port (`-sn`). A
probe leaves with a time to live, or in IPv6 a hop limit, of 1, then 2, and so on; each
router that drops it when the count runs out answers "time exceeded" (RFC 792; RFC 4443,
section 3.3), and the host itself answers the probe as the scan showed it does. The
probe is one the scan learnt the host answers, sent as it was answered, so that a filter
which let the scan's probe through lets the trace's through as well. The evidence is
taken in this order, the first the host gave deciding:

1. a SYN to a TCP port that answered a SYN with a SYN-ACK, else with a reset;
2. an ACK, or a FIN with ACK, to a TCP port that answered that segment with a reset
   (`-sA`, `-sW`, `-sM`, or the TCP probe of `-sO`): a filter may pass it and drop a SYN,
   so such a port is never sent a SYN;
3. an INIT to an SCTP port that answered one (`-sY`, or the SCTP probe of `-sO`);
4. a datagram to a UDP port the host reported closed;
5. an echo request, when the host answered one;
6. the probe of host discovery that found the host, again: a SYN (or, for a scan by
   connection, the connection's SYN), an ACK or an INIT to its port, a datagram to the
   UDP port it reported closed, a timestamp or an address mask request;
7. otherwise a datagram to port 33434, which IANA registers for tracing routes and a
   host almost never listens on.

Hops are probed ten at a time, up to 30, until the host answers; a hop that gave no
answer is asked once more. A SYN that a port answers with a SYN-ACK is followed by a
reset, as in the half-open scan. Each hop's address is looked up for its names unless
`-n` is given.

Every format carries the route: a `Route:` line and a table of hops in the text report,
`route` on the host's JSON line, `trace` and `hop` in the XML document, a `Route:` field
in the line form and the route in the HTML report
([OUTPUT.md, section 8](OUTPUT.md#8-packet-scans-tcp-flags-sctp-ports-ip-protocols-and-routes)).
What a hop shows is the route the probe took: a network that spreads traffic over
several paths may send another protocol, or the next probe, another way, and a router
that sends no "time exceeded", or limits how many it sends, shows as `no answer`. A run
that looks for devices on the local network (`--local-network`) traces nothing, and
refuses the option.

### On Windows

On Windows RaadMap cannot read the answers to packets it builds: that needs a capture
driver, and RaadMap ships none. So `-sS`, `-sA`, `-sW`, `-sM`, `-sY`, `-sO`, `-PA`,
`-PY`, `-PP`, `-PM` and `--traceroute` are refused there before anything is prepared,
each named in the message, with exit code 2. `-PE` for a target that is not on an
attached network stops the run when the scan starts, with exit code 1, before anything
is sent. The scan by connection (`-sT`), the UDP scan
(`-sU`), `-PS`, `-PU` and the methods of local network discovery work as on every other
system.

### The packet trace

`--packet-trace` prints one line on standard error for each packet of the scan, each
with the time since the run began. The report on standard output and the results
files are unchanged by it. It cannot be combined with `-q`.

For a half-open scan a line begins with `SENT` or `RCVD`, then the protocol, the two
ends, the flags of the segment and its numbers. These five lines are from a run of
`raadmap -sS --packet-trace -p 80,81 127.0.0.1` on a Linux machine with a web server
on port 80 and nothing on port 81, the time at the start of each line left off:

- `SENT TCP 127.0.0.1:40869 > 127.0.0.1:80 SYN seq=3316495738 win=65535 mss=1460`
- `RCVD TCP 127.0.0.1:80 > 127.0.0.1:40869 SYN-ACK seq=1476933784 ack=3316495739 win=65495 mss=65495`
- `SENT TCP 127.0.0.1:40869 > 127.0.0.1:80 RST seq=3316495739 win=0`
- `SENT TCP 127.0.0.1:40869 > 127.0.0.1:81 SYN seq=3576672202 win=65535 mss=1460`
- `RCVD TCP 127.0.0.1:81 > 127.0.0.1:40869 RST-ACK seq=0 ack=3576672203 win=0`

Port 80 answered the SYN with a SYN-ACK that acknowledges the number after the SYN's
own, so it is open, and RaadMap reset it. Port 81 answered with a reset, so it is
closed. An unreachable report is a line that begins `RCVD ICMP` and names the type and
code of the message and the probe it was about. Only packets that belong to the scan
are shown, not everything the machine receives.

The other scans of packets RaadMap builds, host discovery by packet and the route trace
write the same two kinds of line, each naming what was sent and what came back: for an
SCTP port `SENT SCTP 10.231.61.10:42071 > 10.231.63.10:3868 INIT tag=3059320733` and
`RCVD SCTP 10.231.63.10:3868 > 10.231.61.10:42071 INIT-ACK vtag=3059320733`, for an
ICMP query `SENT ICMP 10.231.61.10 > 10.231.63.30 timestamp request id=53207 seq=13`,
for the IP protocol scan `SENT protocol 59` with the two addresses, and for the route
the time to live of each probe (`ttl=3`). These lines are from runs in our laboratory,
on a network set aside for it.

A scan by connection builds no packet of its own, so its trace has one line for each
connection attempt, beginning `CONN`, with the port, the state and reason it was given
and how long the attempt took. Connections made to identify a service are traced too,
and say so, after either kind of scan: in the run above the next line was
`CONN TCP 127.0.0.1:80 for identification: connected after 125µs`.

A UDP scan (`-sU`) sends its datagrams through ordinary sockets, so its trace has one
line for each datagram exchange, beginning `DGRM`, with the port, how many bytes were
sent and, for an open port, how many came back, the state and reason it was given and
how long the exchange took.

## Timing and speed

**The rate** is the most new connections RaadMap opens each second, the connections of
service probes included. The default is 100, which is gentle on purpose. The ceiling is
10,000, a guard against a typing slip.

**The pace adapts.** A scan asked for more than 100 a second starts at 100 and doubles
its pace every tenth of a second while connections keep being answered. When more
connections go unanswered than before, it halves the pace. If that helps, the lower pace
stays; if slowing down twice changes nothing, the silence is a filter rather than a
network that cannot keep up, and the earlier pace returns. Only a try that waited the
whole `--timeout` counts as unanswered: a try given up sooner on the adaptive wait
(below) may only have stopped listening before a slow answer came, so it neither speeds
the pace up nor slows it down. `--min-rate` sets the pace
the scan never falls below, and making it equal to `--rate` fixes the pace. `-vv` shows
every change of pace with its reason. [PERFORMANCE.md](PERFORMANCE.md) says how to
tune the pace and how to measure it on your own machine.

**Attempts in flight.** A port that never answers holds its connection attempt for the
whole `--timeout`. To keep the rate up against such ports RaadMap allows rate times
timeout attempts in flight at once (never fewer than 50, never more than 8192, and never
more than this machine's limit on open files leaves room for). When the limit on open
files is what holds a scan back, RaadMap says so before it starts.

**The slowest pace.** However many connections go unanswered, the pace never falls
below `--min-rate`, one connection a second unless you say otherwise.
`--max-scan-delay TIME` says the same thing as a gap: the longest time the scan may be
slowed to leave between the starts of two connections. `--max-scan-delay 100ms` holds
the pace at ten a second or more. It is a ceiling on slowing down and never a reason to
speed up: a delay shorter than the gap of the rate itself holds the pace at the rate,
and a note says so.

**The wait for a port.** `--timeout` (2 seconds by default) is the longest a port is
waited for. Below it, the wait for a TCP port **adapts to each host**, within two
bounds:

- `--initial-rtt-timeout TIME` sets the wait for a port of a host that has not
  answered yet: `--timeout` unless you give it.
- `--min-rtt-timeout TIME` sets the least a port is ever waited for: 100ms, or
  `--timeout` when that is shorter.
- `--timeout` (also spelt `--max-rtt-timeout`) is the ceiling: no port is waited for
  longer.

Once a host has answered (by accepting or refusing a connection, by answering a SYN, by
answering a datagram or by reporting a UDP port closed), RaadMap knows how long its
answers take. It keeps the two figures TCP itself keeps for the same purpose (RFC 6298,
section 2): a smoothed round-trip time, and how much the times vary. A try of a port of
that host is then waited for the smoothed time plus four times the variance, kept
between the least wait and the ceiling. Until a host has answered once there is nothing
to learn from, and its ports get the first wait.

**A port is never settled as filtered or `open|filtered` on a shortened wait.** Only a
try that a later try of the same port will follow is shortened: the last try of a port
always waits the whole `--timeout`. A host that answers in a millisecond is waited on
for 100ms, not two seconds, on the first try of a silent port, so a filtered host on a
fast network is scanned faster, and a slow answer from a host that is otherwise quick is
still caught. In our laboratory a host with 200 closed ports, 200 a filter drops and one
service took 8.1 seconds instead of 13.0 with the fixed wait at `-T3`, and 2.5 instead of
3.9 at `-T4`, with the same state for every port ([PERFORMANCE.md](PERFORMANCE.md) has
the figures). With `--retries 0` a port has only its last try, and the wait does not
shorten. `--retry-sample` keeps the same promise: the ports of the sample are waited for
the whole `--timeout`, since the rest are judged by them, and a port the sample holds
back whose every try was shortened gets one try that waits the whole `--timeout` before
it is settled. That try is sent in the same pass as the sample's, so a round of retries
lasts one `--timeout` however many ports are owed one. Give `--min-rtt-timeout` the value of `--timeout` to
wait the same for every port. The connection scan and the half-open scan work this way.

**A late answer to a half-open probe is kept.** The half-open scan sends every try of a
port with the same sequence number, so a SYN-ACK that comes after a shortened try has
given up is still read during a later try of the same port. A port that answers more
slowly than `--timeout` is therefore `open` whenever its late answer comes while a later
try is listening. The adaptive wait spaces a port's tries differently from the fixed
wait, so such a port can read `open` with the one and `filtered` with the other; in our
laboratory, a port answering after 2.5 seconds under `-sS -T4 --retries 3` read `open`
with the adaptive wait and `filtered` with the fixed one. That is deliberate: the port
answered, so `open` is the more accurate state. A scan by connection cannot see such an
answer, because the operating system has given up the connection by then.

**A UDP port is waited for the whole `--timeout` unless you ask otherwise.** What a
host's answers teach is mostly how quickly its operating system reports a closed port,
and a service can take far longer than that to answer a request: an agent that answers
in 300ms would be missed by a wait learnt from reports that came back within a
millisecond. The wait for a UDP port adapts only when you give `--initial-rtt-timeout`
or `--min-rtt-timeout`. Each request a UDP port is sent then gets one try that waits
the whole `--timeout` before the port is settled, because a port several requests are
written for is sent them in turn, and a service deaf to one may answer another slowly.

Two things to know. A wait shorter than about a second ends before the operating
system would send its connection request a second time, so a lost request is not
repeated by the system; RaadMap's own retries (`--retries`) are what cover loss then,
and they are worth keeping. And the figures are per host: one slow host does not slow
the others. `--reason` and `-v` print each host's figures in the readable report
(`Answer wait:`), `-vv` logs them when a host is done, `-d` shows the wait each
attempt was given, and the JSON lines and the XML carry them for every host
([OUTPUT.md](OUTPUT.md)).

**Timing templates** set all of this with one number. These are RaadMap's own values,
chosen for a connect scanner; the names in the third column are accepted for the same
numbers because people already type them.

<!-- generated: timing-templates. Do not edit by hand: see internal/cli/reference_test.go -->
| `-T` | Name | Also accepted | Rate a second | Attempts in flight | Identified at once | Connection timeout | Retries | Retry sample | Probe timeout | Greeting wait | Port budget |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | `crawl` | `paranoid` | 1 | 1 | 1 | 10s | 3 | every silent port | 10s | 5s | 1m0s |
| 1 | `careful` | `sneaky` | 5 | 5 | 2 | 5s | 2 | every silent port | 6s | 3s | 40s |
| 2 | `gentle` | `polite` | 25 | 75 | 10 | 3s | 2 | every silent port | 4s | 2s | 30s |
| 3 | `normal` | `normal` | 100 | 200 | 50 | 2s | 1 | every silent port | 3s | 2s | 20s |
| 4 | `brisk` | `aggressive` | 1000 | 1500 | 100 | 1.5s | 1 | 64 ports | 2s | 1.5s | 12s |
| 5 | `sprint` | `insane` | 5000 | 5000 | 200 | 1s | 0 | every silent port | 1.5s | 1s | 8s |

- `-T0` (`crawl`): one connection a second, for equipment that a busier scan could upset.
- `-T1` (`careful`): five connections a second, for fragile hosts and thin links.
- `-T2` (`gentle`): a quarter of the normal pace, for production systems in working hours.
- `-T3` (`normal`): the default: one hundred connections a second.
- `-T4` (`brisk`): a thousand connections a second, for a fast and reliable network.
- `-T5` (`sprint`): five thousand connections a second and no retries, for a local network where speed matters more than certainty.
<!-- end generated: timing-templates -->

How to read the columns:

- **Rate a second**: the ceiling on new connections each second. The scan starts at 100
  (or at the rate, if lower) and climbs to it.
- **Attempts in flight**: connection attempts under way at once. Templates 0 and 1 fix
  it; the others size it from the rate and the connection timeout.
- **Identified at once**: services being identified at the same time.
- **Connection timeout**: how long a port may take to answer before it counts as silent.
- **Retries**: further tries for a silent port. Template 5 makes none: on a network that
  loses packets it can report an open port as filtered.
- **Retry sample**: template 4 tries 64 of a host's silent ports again first, and when
  none of them answers takes the rest as filtered without another try. That saves a
  whole round against a host whose silence is plainly a filter, at a small cost in
  certainty.
- **Probe timeout**, **Greeting wait**, **Port budget**: the time for one service probe,
  for a service that speaks first, and for identifying one port in all.

Any option below overrides its part of the template, whichever order they are given in.

<!-- generated: options-timing. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-T 0-5`, `--timing 0-5`

Timing template: one number that sets rate, connections in flight, time limits and retries together, from 0 (slowest) to 5 (fastest). Any option below overrides its part of the template.

- Default: `3`
- Example: `raadmap -T4 127.0.0.1`

#### `--rate N`, `--max-rate N`

Most new connections a second, service probes included (ceiling 10000). A scan starts at 100 a second and doubles its pace while connections keep being answered.

- Default: `100`
- Example: `raadmap --rate 500 127.0.0.1`

#### `--min-rate N`

Never slow below N connections a second, even when connections stop being answered. If N is above -rate the rate is raised to N, which fixes the pace.

- Default: `1`
- Example: `raadmap --rate 1000 --min-rate 200 127.0.0.1`

#### `--scan-delay TIME`

Leave at least TIME between the starts of two connections. It is another way to write -rate: 100ms is 10 a second. The longest delay is 1s.

- Default: none
- Example: `raadmap --scan-delay 50ms 127.0.0.1`

#### `--max-scan-delay TIME`

Never let the pace fall below one connection every TIME. A scan slows down when connections stop being answered, as far as one connection a second; this sets the slowest pace it may be brought to. It is another way to write -min-rate: 100ms is 10 a second. It never makes a scan faster than -rate. The longest delay is 1s.

- Default: `1s`
- Example: `raadmap --max-scan-delay 100ms 127.0.0.1`

#### `--concurrency N`, `--max-parallelism N`

Most connection attempts in flight at once. By default it is sized so the rate can be kept up against ports that never answer: rate times -timeout, at least 50.

- Default: `from rate and timeout`
- Example: `raadmap --concurrency 100 127.0.0.1`

#### `--min-concurrency N`, `--min-parallelism N`

Allow at least N connection attempts in flight, raising -concurrency if it is lower.

- Default: none
- Example: `raadmap --min-concurrency 200 127.0.0.1`

#### `--identify-concurrency N`

Most services identified at once.

- Default: `50`
- Example: `raadmap --identify-concurrency 10 127.0.0.1`

#### `--timeout TIME`, `--max-rtt-timeout TIME`

Longest wait for a port to answer. The wait for a TCP port adapts to each host below this ceiling (-initial-rtt-timeout, -min-rtt-timeout), and a UDP port is waited for this long unless one of those two is given. No port is settled on a shorter wait: a TCP port silent for this long is filtered, and a UDP port is left between open and filtered.

- Default: `2s`
- Example: `raadmap --timeout 800ms 127.0.0.1`

#### `--initial-rtt-timeout TIME`

Wait TIME for a port of a host that has not answered yet. The wait for a TCP port adapts to each host: once a host has answered, every try of its ports but the last is waited for as long as its answers show is needed, the smoothed round-trip time plus four times its variance, the arithmetic of TCP's own timer (RFC 6298), never less than -min-rtt-timeout and never more than -timeout. The last try of a port always waits -timeout, so a slow answer is not taken for silence. A host that answers quickly is then scanned quickly, and a slow one keeps the time it needs. Giving this option or -min-rtt-timeout makes the wait for a UDP port adapt as well, and each request a UDP port is sent then gets one try that waits -timeout.

- Default: `-timeout`
- Example: `raadmap --initial-rtt-timeout 500ms 127.0.0.1`

#### `--min-rtt-timeout TIME`

Never wait less than TIME for a port, however quickly its host answers (see -initial-rtt-timeout). Giving it makes the wait for a UDP port adapt as well. Give it the value of -timeout to wait the same for every port.

- Default: `100ms, or -timeout when that is shorter`
- Example: `raadmap --min-rtt-timeout 50ms 127.0.0.1`

#### `--retries N`, `--max-retries N`

Try a silent port N more times before calling it filtered. A port that refuses is never retried: a refusal is an answer.

- Default: `1`
- Example: `raadmap --retries 3 127.0.0.1`

#### `--retry-sample N`

In each retry round, try N of a host's silent ports first, each waited for the whole -timeout; when none answers, settle the rest without retrying them (a TCP port as filtered), except that one never yet waited for the whole -timeout first gets one try that waits that long. 0 retries every silent port.

- Default: `0`
- Example: `raadmap --retries 2 --retry-sample 32 127.0.0.1`

#### `--host-timeout TIME`

Give up on a host TIME after its first connection attempt. What was found is kept; ports not reached are left untested and the closing remarks say so. 0 is no limit.

- Default: `0`
- Example: `raadmap --host-timeout 5m 127.0.0.0/30`

#### `--probe-timeout TIME`

Time allowed for each service probe's conversation.

- Default: `3s`
- Example: `raadmap --probe-timeout 5s 127.0.0.1`

#### `--greeting-wait TIME`

How long to wait for a service that speaks first.

- Default: `2s`
- Example: `raadmap --greeting-wait 1s 127.0.0.1`

#### `--port-budget TIME`

Most time spent identifying one port. The greeting and the probes registered for the port number always run in full; 0 is no limit.

- Default: `20s`
- Example: `raadmap --port-budget 10s 127.0.0.1`

#### `--host-group N`, `--max-hostgroup N`

Scan N hosts side by side, taking each port across all of them before the next port, so consecutive connections go to different hosts.

- Default: `256`
- Example: `raadmap --host-group 4 127.0.0.0/29`

#### `--min-hostgroup N`

Scan at least N hosts side by side, raising -host-group if it is lower.

- Default: none
- Example: `raadmap --min-hostgroup 8 127.0.0.0/29`
<!-- end generated: options-timing -->

## Output

**The readable report goes to standard output**, with no option needed: a heading, then
for each address its names, whether it answered, a table of its ports and, under each
port, what the service states. **Every other format goes to the file you name**, one
format each:

| Format | Option | What it is |
|---|---|---|
| Readable text | `-oN FILE` | The same report, in a file |
| XML | `-oX FILE` | A document for tools that read scan reports in XML |
| Line form | `-oG FILE` | For each host a status line, then one line with its ports, for `grep`, `awk` and `cut` |
| JSON lines | `-oJ FILE` | One JSON object that names the run, then one for each reported port, then one for each host |
| HTML report | `-oH FILE` | One page for a browser, with nothing to fetch, that shows every host, port, service and vulnerability |
| All five | `-oA BASE` | `BASE.txt`, `BASE.xml`, `BASE.grep`, `BASE.jsonl` and `BASE.html` |

[OUTPUT.md](OUTPUT.md) describes the layout of each format and every field.

- When results go to files, the readable report is still shown on standard output, so a
  person running the scan sees what was found. `-q` leaves it out.
- `-` as the file name sends that format to standard output in place of the readable
  report: `-oJ -` for JSON lines, `-oX -` for XML, `-oG -` for the line form. Standard
  output can carry one format, and a file one format.
- Every file is created before the scan starts, so a path that cannot be written stops
  the run at once rather than after the scan. A file that exists is replaced, unless
  `--append-output` asks for the run to be added to it.
- Every format is written when the scan ends, from the same finished results, through
  the same writer (`output.WriteReport`), so a fact in one is in the others. The one
  exception is JSON lines with `--no-vuln`, below.

**Adding to files.** With `--append-output` the readable report, the line form and
the JSON lines of a run are written after what their files already hold, so one file
can gather the runs of a week. An XML file holds one document, and a second document
after the first would leave a file no reader of XML accepts. RaadMap therefore writes
an XML file that is new or empty as usual, and refuses one that already holds a
document, before anything is sent and with every file left as it was.

**Continuing a scan that was stopped.** A scan stopped with Ctrl-C writes what it has
found, and its JSON lines mark each address it was not done with. `--resume FILE`
reads those lines and finishes the scan: the addresses the earlier scan was done with
are taken from the file as they stand, the others are scanned, and the two are written
together as one complete report in every format. Given without targets, it repeats the
command line recorded in the file, so `raadmap --resume scan.jsonl` is all there is to
type; options given beside it (a faster `--rate`, a `-v`) are added. A file that is not
RaadMap's JSON lines, or that was written for other targets, ports or options, is
refused with the reason. [OUTPUT.md, section 9](OUTPUT.md#9-adding-to-a-file-and-continuing-a-scan), has the detail of both.

**A stylesheet for the XML report.** `--stylesheet ADDRESS` makes the XML report name
an XSL stylesheet, a path or a URL, by which a browser or `xsltproc` shows it as a
page. RaadMap's own is [`raadmap.xsl`](raadmap.xsl); `--webxml` names the copy in the
repository on the web,
`https://raw.githubusercontent.com/CortexTrace/raadmap/main/docs/raadmap.xsl`. By
default the report names none, which `--no-stylesheet` states.

**No keys are read.** RaadMap reads nothing from the keyboard while a scan runs: the
command line says everything, `--stats-every` prints progress, and Ctrl-C stops the
scan and writes what was found. That is the default and the only way it works;
`--noninteractive` is accepted so that a command line which says so keeps working.

**What is reported.** By default each open port is reported, and closed and filtered
ports are counted for each host but not listed. `--show-closed`, `--show-filtered` and
`--show-all` list them too, each with its reason. The reason is in the XML, the line
form and the JSON lines whether or not `--reason` is given.

**The readable report** has three settings on the command line:

| Option | Effect on the report |
|---|---|
| `--reason` (and `-A`) | Adds a `REASON` column to the table of ports and says what shows that each host is up |
| `-v`, `-vv`, `-vvv`, `-d` | Full detail: no list is cut short, and each port carries the reason for its state, the database entry that matched and the answer the identification came from |
| neither | The standard report |

At every level, when more than ten addresses did not answer they are counted in the
totals instead of each getting a heading, so the report of a wide range stays readable.
The other formats list every address.

**Colour.** On a terminal the readable report and the lines on standard error are
coloured, each area in its own colour: port states, the name of each service, labels,
vulnerabilities by severity, notes and errors.
[OUTPUT.md, section 2](OUTPUT.md#2-the-text-report), lists them under "Colour on a
terminal". The
words are the same with colour and without, so nothing is said by colour alone.
`--color WHEN` (also spelt `--colour`) says when:

| `WHEN` | The readable report on standard output, and the lines on standard error |
|---|---|
| `auto` (the default) | Each is coloured when that stream is a terminal, and plain when it is a pipe or a file. Both are plain when the `NO_COLOR` environment variable is set to anything but the empty string ([no-color.org](https://no-color.org)), and when `TERM` is `dumb` |
| `always` | Both are coloured, whatever they are written to and whatever the environment says |
| `never` | Neither is coloured |

- Each stream is judged by what it is. When standard error is sent to a file and the
  report is left on the terminal, the report is coloured and the file is plain.
- `always` is for a reader that shows colour and is not a terminal, a pager for one:
  `raadmap --color always 127.0.0.1 | less -R`.
- **A file named with an output option is never coloured**, whatever `--color` says:
  `-oN report.txt` writes the words alone, and so do the files of `-oA`. Only the
  readable report has colours; JSON lines, XML, the line form and the HTML report sent
  to standard output with `-` are written as they always are.
- On Windows 10 and later RaadMap asks the console to act on colour sequences, and
  gives the console back as it found it when it exits. A console that cannot, as on an
  older Windows, gets plain text, with `--color always` as well. A terminal that is not a console to Windows (a pipe to another program's
  window, as some terminals for Git make) is a pipe to RaadMap, and `--color always`
  colours it.
- The colours are the ones your terminal's theme defines, so a light theme and a dark
  one each show their own shades. Sentences stay in the terminal's own colour; a
  colour is put on a label, a state, a name or a mark.
- The `vuln` and `vendor` commands and `--iflist` follow the same rules, and take the
  same option (`raadmap vuln status --color never`): an error is red, a label is blue,
  and `vuln lookup` colours each match's identifier and severity by its band and marks
  one known to be exploited, as the scan's report does.
- The shells' completions offer `auto`, `always` and `never` after `--color`.

**Product identifiers and vulnerabilities.** After the scan each product reported is
given its product identifiers (CPE 2.3), and its version is checked against the local
vulnerability index when one has been built with `raadmap vuln update`. Matching reads
that index and the product table on this machine and opens no network connection; a
scan never downloads anything. With no index the report says so in one closing line
that names the command to build one. Every match is made from the product and version
alone and is a lead to check, never a finding; [VULNERABILITIES.md](VULNERABILITIES.md)
explains how far one can be trusted. The index is looked for in the directory named by
the `RAADMAP_VULN_DIR` environment variable, or else in your user cache directory
([VULNERABILITIES.md](VULNERABILITIES.md), "Where the index lives").

`--vuln-limit N` sets how many vulnerabilities one port lists at most, in the readable
report, the JSON lines, the XML and the HTML report; the default is 50 and `0` lists
every match. A limit keeps every match known to be exploited, even beyond N, and then
the highest scores.
Each port says how many matched in all, and when the limit left any out a closing note
says how many and names this option. The standard readable report shows ten of the
matches kept for a port and every further one known to be exploited; `-v` shows them
all.

`--no-vuln` leaves identifiers and vulnerabilities out. Because nothing is then added
after the scan, JSON lines are written port by port while it runs, so a long scan shows
its results as it finds them. Without the option the lines are written when the scan
ends, so that every line carries its identifiers and vulnerabilities.

**Standard error** carries what is not a result, in this order:

1. Notes about the run as planned: a setting that was adjusted, an option with no effect.
   A note also comes while the run goes on when something can leave the result
   incomplete: rows of the neighbour table that could not be read, or a table that could
   not be read at all. These are printed at every verbosity, once each.
2. With `-v`: what the scan is about to do, then each host found up or down and each
   open port as it is found. With `-vv`: changes of pace and each host's totals too.
   With `-vvv` or `-d`: every connection attempt and how it ended.
3. With `--stats-every`: a progress line at that interval, with the share of ports
   settled, the open ports so far, the pace in force and an estimate of the time left.
4. Closing remarks, after the results: how many hosts gave no answer to host discovery
   and so were not scanned, and anything that makes the results less than complete, such
   as addresses excluded, ports left untested when a host's time limit ran out, or ports
   this machine could not test. A complete scan has none. When the readable report is
   not on standard output (another format was sent there), its closing notes are
   repeated here so they are not lost. The caveats among them are not repeated: each
   was printed as a note when it arose (item 1).

`-q` prints nothing on standard error but errors.

Text that a scanned service sent is untrusted. Every format makes it safe before it is
written ([OUTPUT.md, section 1](OUTPUT.md#1-text-from-a-service-is-untrusted)), so the report can be printed on a terminal
whatever a service sent: no control character, escape sequence or character that
reorders text gets through, and no such text can start a line of its own.

**Interrupting a scan** (Ctrl-C) stops it cleanly: what was found is written to every
output, the closing remarks say how many ports were left untested, and the exit code
is 1.

<!-- generated: options-output. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-oN FILE`, `--output-text FILE`

Write the readable report to FILE ("-" for standard output).

- Default: none
- Example: `raadmap -oN scan.txt 127.0.0.1`

#### `-oX FILE`, `--output-xml FILE`

Write the XML report to FILE ("-" for standard output).

- Default: none
- Example: `raadmap -oX scan.xml 127.0.0.1`

#### `-oG FILE`, `--output-grep FILE`

Write the line form to FILE ("-" for standard output): for each host a status line, then one line with its ports.

- Default: none
- Example: `raadmap -oG scan.grep 127.0.0.1`

#### `-oJ FILE`, `-o FILE`, `--output-jsonl FILE`

Write JSON lines to FILE ("-" for standard output): one object for each reported port, then one for each host.

- Default: none
- Example: `raadmap -oJ scan.jsonl 127.0.0.1`

#### `-oH FILE`, `--output-html FILE`

Write the HTML report to FILE ("-" for standard output): one page for a browser, with nothing to fetch, that shows every host, port, service and vulnerability.

- Default: none
- Example: `raadmap -oH scan.html 127.0.0.1`

#### `-oA BASE`, `--output-all BASE`

Write every format at once: BASE.txt, BASE.xml, BASE.grep, BASE.jsonl and BASE.html.

- Default: none
- Example: `raadmap -oA scan 127.0.0.1`

#### `--append-output`

Add to the results files named instead of replacing them. The readable report, the line form and the JSON lines of this run are written after what a file already holds. An XML file holds one document, and a second document after the first would leave a file no reader accepts, so an XML file that already holds something is refused before the scan starts: give that output a new name.

- Default: off
- Example: `raadmap --append-output -oN scan.txt 127.0.0.1`

#### `--resume FILE`

Continue a scan that was stopped, from the JSON lines (-oJ) it wrote. Every address the earlier scan was done with is taken from FILE as it stands and is not scanned again; every other address is scanned. Given without targets, the option repeats the command line recorded in FILE, so the results go where they went before, the complete results in place of the partial ones; options given beside it are added to that command line. Given with targets, the run brings its own command line, which must describe the same scan: FILE is refused when it was written for other targets, other ports or other options that shape a result.

- Default: none
- Example: `raadmap --resume scan.jsonl`

#### `--stylesheet ADDRESS`

Name an XSL stylesheet in the XML report: a path or a URL from which a reader, a browser for one, loads the rules that show the report as a page. RaadMap's own stylesheet is docs/raadmap.xsl in its repository. The report itself is the same with or without one.

- Default: none
- Example: `raadmap --stylesheet raadmap.xsl -oX scan.xml 127.0.0.1`

#### `--webxml`

The same as -stylesheet with the address of RaadMap's own stylesheet on the web, in the project's repository (docs/REFERENCE.md gives the address in full).

- Default: off
- Example: `raadmap --webxml -oX scan.xml 127.0.0.1`

#### `--no-stylesheet`

Name no stylesheet in the XML report. This is the default; the option states it.

- Default: `on`
- Example: `raadmap --no-stylesheet -oX scan.xml 127.0.0.1`

#### `--open`

Report open ports only. This is the default for TCP ports, and the option states it. In a UDP scan it also leaves out the few silent ports that are otherwise listed for a host that reports its closed ones.

- Default: off
- Example: `raadmap --open 127.0.0.1`

#### `--show-closed`

Report each closed port as well, with the reason.

- Default: off
- Example: `raadmap -p 1-100 --show-closed 127.0.0.1`

#### `--show-filtered`

Report each filtered port as well, with the reason.

- Default: off
- Example: `raadmap --show-filtered 127.0.0.1`

#### `--show-all`

Report every port in every state: -show-closed and -show-filtered together.

- Default: off
- Example: `raadmap -p 20-25 --show-all 127.0.0.1`

#### `--no-vuln`

Leave product identifiers and vulnerabilities out of the results. By default each product reported is given its identifiers (CPE 2.3) and, when a local index has been built with raadmap vuln update, its version is checked against the published vulnerabilities in it. That reads files on this machine only and sends nothing. Results are then written when the scan ends; with this option JSON lines are written port by port while it runs.

- Default: off
- Example: `raadmap --no-vuln -oJ - 127.0.0.1`

#### `--vuln-limit N`

List at most N vulnerabilities for one port, in the readable report, the JSON lines, the XML and the HTML report. Every match known to be exploited is listed whatever the limit; the rest of the room goes to the highest scores. Each port still says how many matched in all, and a closing note says how many the limit left out. 0 lists every match.

- Default: `50`
- Example: `raadmap --vuln-limit 0 -oJ scan.jsonl 127.0.0.1`

#### `--reason`

Add a REASON column to the readable report, saying why each port is in its state, and say what shows that each host is up. The other formats carry the reason whether or not this is given.

- Default: off
- Example: `raadmap --reason 127.0.0.1`

#### `--color WHEN`, `--colour WHEN`

Say when the screen is coloured: auto, always or never. With "auto", the readable report on standard output and the lines on standard error are each coloured when that stream is a terminal, and plain when it is a pipe or a file, when the NO_COLOR variable is set or when TERM is "dumb". "always" colours both whatever they are written to, and "never" colours neither. A report written to a file named with an output option is never coloured. Also spelt --colour.

- Default: `auto`
- Example: `raadmap --color never 127.0.0.1`

#### `--packet-trace`

Print a line on standard error for every packet of the scan. A half-open scan (-sS) shows each segment it sends (SENT) and each answer it reads (RCVD), with addresses, ports, flags and sequence numbers. A scan by connection or by datagram (-sU) sends no packet of its own making, so it shows one line for each connection attempt (CONN) or datagram exchange (DGRM) and how it ended.

- Default: off
- Example: `raadmap --packet-trace -p 80 127.0.0.1`

#### `-v`, `--verbose`

Say more. On standard error -v reports hosts and open ports as they are found, -vv adds changes of pace and each host's totals, -vvv every connection attempt. From -v the readable report is also written in full detail: no list is cut short, and each port carries the reason for its state, the database entry that matched and the answer the identification came from.

- Default: off
- Example: `raadmap -vv 127.0.0.1`

#### `-d`, `--debug`

The same as -vvv.

- Default: off
- Example: `raadmap -d -p 22 127.0.0.1`

#### `-q`, `--quiet`

Print nothing on standard error but errors: no notes, no progress and no closing remarks. When results go to files, the readable report is not shown on standard output either.

- Default: off
- Example: `raadmap -q -oJ scan.jsonl 127.0.0.1`

#### `--noninteractive`

Read no key from the keyboard while a scan runs. RaadMap never does: a scan is steered by its command line alone, and Ctrl-C stops it and writes what was found. The option is accepted so existing command lines keep working.

- Default: `always on`
- Example: `raadmap --noninteractive 127.0.0.1`

#### `--stats-every TIME`

Print a progress line on standard error every TIME.

- Default: none
- Example: `raadmap -p- --stats-every 10s 127.0.0.1`
<!-- end generated: options-output -->

## Other

`--iflist` prints what this machine itself has, and exits: each network interface
with its state, the size of the largest packet it carries (MTU), its hardware address
and its addresses, then the routes, each with its destination, the router packets are
handed to (or `on link` for a network the interface is attached to), its interface
and, where the system states one, its cost. It reads what the operating system keeps
and sends nothing. The routes are read on Linux, macOS, the BSDs and Windows; on any
other system the interfaces are listed and the listing says that the routes are not.
It is the place to look for the name to give `-e`.

<!-- generated: options-other. Do not edit by hand: see internal/cli/reference_test.go -->
#### `--iflist`

Print the network interfaces of this machine (name, state, hardware address and addresses) and its routes, and exit. Nothing is sent.

- Default: off
- Example: `raadmap --iflist`

#### `-V`, `--version`

Print the version and exit.

- Default: off
- Example: `raadmap --version`

#### `-h`, `--help`

Print this help and exit.

- Default: off
- Example: `raadmap -h`
<!-- end generated: options-other -->

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan ran to its end and every output was written. Finding no open port is not an error |
| 1 | The scan could not start, could not finish or could not write its results: a name that does not resolve, a file that cannot be read or written, a scan that was interrupted |
| 2 | The command line was wrong, or asked for something RaadMap refuses |

## Accepted spellings

RaadMap's own options are the long names in the first column. Beside them it accepts
the spellings people already type for a port scanner, so a person or a script can move
to RaadMap without relearning or rewriting. A spelling is accepted only when RaadMap
does what it asks for. Everything else is refused with a message (next section), never
silently ignored.

<!-- generated: spellings. Do not edit by hand: see internal/cli/reference_test.go -->
| RaadMap's option | Letter forms | Other names | Value |
|---|---|---|---|
| `--targets` |  |  | `LIST` |
| `--targets-file` | `-iL` |  | `FILE` |
| `--exclude` |  |  | `LIST` |
| `--exclude-file` |  | `--excludefile` | `FILE` |
| `--max-targets` |  |  | `N` |
| `--ipv6` | `-6` |  |  |
| `--ipv4` | `-4` |  |  |
| `--list-targets` | `-sL` |  |  |
| `--ports` | `-p` |  | `PORTS` |
| `--top-ports` |  |  | `N` |
| `--fast` | `-F` |  |  |
| `--exclude-ports` |  |  | `PORTS` |
| `--in-order` | `-r` |  |  |
| `--skip-discovery` | `-Pn`, `-P0`, `-PN` |  |  |
| `--discovery-only` | `-sn`, `-sP` |  |  |
| `--discovery-ports` |  |  | `PORTS` |
|  | `-PS` |  | `PORTS`, joined on or left out |
|  | `-PA` |  | `PORTS`, joined on or left out |
|  | `-PU` |  | `PORTS`, joined on or left out |
|  | `-PY` |  | `PORTS`, joined on or left out |
| `--discovery-timestamp` | `-PP` |  |  |
| `--discovery-mask` | `-PM` |  |  |
| `--local-network` |  |  |  |
| `--discovery-neighbours` | `-PR` |  |  |
| `--discovery-echo` | `-PE` |  |  |
| `--interface` | `-e` |  | `NAME` |
| `--discovery-passes` |  |  | `N` |
| `--no-reverse` | `-n` |  |  |
| `--reverse-always` | `-R` |  |  |
| `--system-dns` |  |  |  |
| `--dns-servers` |  |  | `LIST` |
| `--reverse-timeout` |  |  | `TIME` |
| `--connect` | `-sT` |  |  |
| `--syn` | `-sS` |  |  |
| `--ack` | `-sA` |  |  |
| `--window` | `-sW` |  |  |
| `--fin-ack` | `-sM` |  |  |
| `--sctp` | `-sY` |  |  |
| `--ip-protocols` | `-sO` |  |  |
| `--traceroute` |  |  |  |
| `--udp` | `-sU` |  |  |
| `--identify` | `-sV` |  |  |
| `--depth` |  |  | `DEPTH` |
| `--version-light` |  |  |  |
| `--version-all` |  |  |  |
| `--version-intensity` |  |  | `0-9` |
| `--all-detail` | `-A` |  |  |
| `--no-capability-questions` |  |  |  |
| `--probe-fragile-ports` |  |  |  |
| `--version-trace` |  |  |  |
| `--user-agent` |  |  | `TEXT` |
| `--db` |  |  | `DIR` |
| `--unprivileged` |  |  |  |
| `--timing` | `-T` |  | `0-5` |
| `--rate` |  | `--max-rate` | `N` |
| `--min-rate` |  |  | `N` |
| `--scan-delay` |  |  | `TIME` |
| `--max-scan-delay` |  |  | `TIME` |
| `--concurrency` |  | `--max-parallelism` | `N` |
| `--min-concurrency` |  | `--min-parallelism` | `N` |
| `--identify-concurrency` |  |  | `N` |
| `--timeout` |  | `--max-rtt-timeout` | `TIME` |
| `--initial-rtt-timeout` |  |  | `TIME` |
| `--min-rtt-timeout` |  |  | `TIME` |
| `--retries` |  | `--max-retries` | `N` |
| `--retry-sample` |  |  | `N` |
| `--host-timeout` |  |  | `TIME` |
| `--probe-timeout` |  |  | `TIME` |
| `--greeting-wait` |  |  | `TIME` |
| `--port-budget` |  |  | `TIME` |
| `--host-group` |  | `--max-hostgroup` | `N` |
| `--min-hostgroup` |  |  | `N` |
| `--output-text` | `-oN` |  | `FILE` |
| `--output-xml` | `-oX` |  | `FILE` |
| `--output-grep` | `-oG` |  | `FILE` |
| `--output-jsonl` | `-oJ`, `-o` |  | `FILE` |
| `--output-html` | `-oH` |  | `FILE` |
| `--output-all` | `-oA` |  | `BASE` |
| `--append-output` |  |  |  |
| `--resume` |  |  | `FILE` |
| `--stylesheet` |  |  | `ADDRESS` |
| `--webxml` |  |  |  |
| `--no-stylesheet` |  |  |  |
| `--open` |  |  |  |
| `--show-closed` |  |  |  |
| `--show-filtered` |  |  |  |
| `--show-all` |  |  |  |
| `--no-vuln` |  |  |  |
| `--vuln-limit` |  |  | `N` |
| `--reason` |  |  |  |
| `--color` |  | `--colour` | `WHEN` |
| `--packet-trace` |  |  |  |
| `--verbose` | `-v` |  | may be repeated |
| `--debug` | `-d` |  | may be repeated |
| `--quiet` | `-q` |  |  |
| `--noninteractive` |  |  |  |
| `--stats-every` |  |  | `TIME` |
| `--iflist` |  |  |  |
| `--version` | `-V` |  |  |
| `--help` | `-h` |  |  |
<!-- end generated: spellings -->

Two of these are accepted although they change nothing, because they ask for what
RaadMap always does: `-r` (ports are always taken in order) and `--noninteractive` (it
never reads the keyboard). Asking for the opposite, for example `--in-order=false`, is
refused. Two more state a default out loud and change nothing either: `--system-dns`
and `--no-stylesheet`. `--open` states the default for TCP ports too, and in a UDP scan
leaves out the few silent ports otherwise listed. Two more name what RaadMap does unless
told otherwise: `-sT` (scan TCP ports by connection) and `--unprivileged` (need no
privileges). Either may be given to say so out loud, and either together with `-sS` is
a contradiction, which is refused and never settled quietly in favour of one. Beside
`-sU`, `-sT` adds TCP ports scanned by connection to the UDP scan, and `-sS` adds TCP
ports scanned half-open.

## What RaadMap refuses, and why

Some spellings are recognised and refused. The refusal names the option and gives the
reason, and the exit code is 2. There are three kinds:

- **Not implemented yet.** Features RaadMap means to have. Until one exists its option
  is refused, so a script never believes it ran a scan it did not run.
- **Not available.** Things RaadMap does not do and makes no promise of, mostly because
  they need kinds of packet RaadMap does not build.
- **Out of scope.** Every option whose purpose is to keep a scan from being seen or
  traced by the people defending a network: decoys, forged sources, fragmented or
  hand-altered packets, relays through other machines. RaadMap is for assessing systems
  you are authorised to assess, and an authorised scan has no need to hide. These will
  not be added.

<!-- generated: refused. Do not edit by hand: see internal/cli/reference_test.go -->
**Not implemented yet**

| Spellings | What they ask for | What RaadMap offers |
|---|---|---|
| `-O`, `--osscan-guess`, `--osscan-limit`, `--fuzzy`, `--max-os-tries` | operating system detection by network stack | RaadMap reports the operating system a service itself states, in each record's "os" field and each host's "os" list |
| `-sC`, `--script`, `--script-args`, `--script-args-file`, `--script-help`, `--script-trace`, `--script-updatedb` | scripts |  |

**Not available**

| Spellings | What they ask for | What RaadMap offers |
|---|---|---|
| `-sZ` | an SCTP scan by COOKIE ECHO; SCTP ports are scanned by INIT with -sY |  |
| `-sR` | a separate RPC scan; services are identified with -sV |  |
| `-PO`, `--send-eth`, `--send-ip`, `--discovery-ignore-rst` | this way of host discovery | Host discovery uses TCP connections or SYNs (-PS, -discovery-ports), ACKs (-PA), UDP datagrams (-PU), SCTP INITs (-PY), ICMP echo, timestamp and address mask requests (-PE, -PP, -PM) and, on attached networks, the neighbour table (-PR); -Pn skips it |
| `--disable-arp-ping` | a switch for the neighbour table alone; name the methods you want with -PS, -PE and -PR, or skip host discovery with -Pn |  |
| `--defeat-rst-ratelimit`, `--defeat-icmp-ratelimit`, `--nsock-engine`, `--script-timeout` | this pacing control | Use -rate, -min-rate, -max-scan-delay, -timeout and -retries, or a timing template (-T0 to -T5) |
| `-oS`, `-oM` | this output format; it writes -oN, -oX, -oG, -oJ and -oH |  |
| `--privileged` | a way to be told it has privileges; a scan that sends packets of RaadMap's own making (-sS, say) finds out by opening the sockets it needs, and says what is missing when it cannot |  |
| `--datadir`, `--servicedb`, `--versiondb`, `--port-ratio`, `--allports` | this option |  |
| `-iR` | scanning addresses picked at random; it scans only the targets you name |  |

**Out of scope, their purpose being to hide a scan from defenders**

| Spellings | What they ask for | What RaadMap offers |
|---|---|---|
| `-D` | sending decoy scans from other addresses |  |
| `-S`, `--spoof-mac` | forging the source of a scan |  |
| `-g`, `--source-port` | forging the source port to slip past a filter |  |
| `-f`, `--mtu` | splitting packets into fragments |  |
| `--data`, `--data-string`, `--data-length`, `--ip-options`, `--ttl`, `--badsum`, `--adler32`, `--scanflags` | altering packets by hand |  |
| `-sN`, `-sF`, `-sX` | sending packets no ordinary client sends |  |
| `-sI` | scanning through an unwitting third machine |  |
| `-b` | bouncing a scan through someone else's FTP server |  |
| `--proxies`, `--proxy` | relaying a scan through other machines |  |
| `--randomize-hosts` | shuffling the order of hosts |  |
<!-- end generated: refused -->

## Moving from another scanner

Command lines written for another port scanner mostly run unchanged. The differences
that matter:

- **The default scan is the one that needs nothing.** RaadMap scans TCP ports by
  ordinary connection (`-sT`) unless you ask for another kind, and UDP ports (`-sU`) by
  ordinary datagram. Being root does not change the kind of scan: a scan is half-open
  (`-sS`), ACK (`-sA`), window (`-sW`), FIN-ACK (`-sM`), SCTP INIT (`-sY`) or of IP
  protocols (`-sO`) only when the command line says so ([Scans of packets RaadMap
  builds](#scans-of-packets-raadmap-builds)). Requests for a kind of scan RaadMap does
  not have are refused, not quietly turned into one it does.
- **A scan of packets never falls back.** Without the right to send its own packets
  RaadMap stops
  with a message that says what is needed, and sends nothing. It does not run a
  connection scan in its place, so a results file is never the product of a scan you
  did not ask for.
- **A half-open scan closes what it opens.** A port that answers SYN-ACK is sent a
  reset by RaadMap itself, at once.
- **`--packet-trace` traces connections and datagrams too.** For `-sS` it prints every
  segment sent and every answer read. A scan by connection or by datagram builds no
  packet of its own, so there it prints one line for each connection attempt or
  datagram exchange and how it ended.
- **`-sU` works without root.** It uses a connected socket, which the operating system
  tells when a host reports a port closed. `-sU` alone scans UDP ports only; `-sU -sT`
  or `-sU -sS` scans both.
- **UDP's default is 100 ports, not 1000.** A UDP scan is slow because hosts limit the
  error messages that mark a port closed, so the default is the hundred most common
  UDP ports. `--top-ports` or `-p` asks for more.
- **`U:` and `T:` in `-p` carry on** to the items after them, as you are used to:
  `-p U:53,161,T:22,80`. A port marked for a transport the run does not scan is
  refused with a message, where you may be used to it being passed over. `S:` marks the
  ports of the SCTP INIT scan (`-sY`).
- **The pace of a UDP scan sets itself.** There is no option to defeat a host's limit
  on error messages, because there is no such thing: RaadMap slows down to the limit
  it observes, and `--min-rate` is how you tell it not to.
- **`open|filtered` ports are counted, and the telling ones listed.** The few silent
  ports of a host that reports its closed ones are listed without `--show-filtered`.
- **Host discovery uses the right you give it.** Without the right to send packets of
  its own making it is by TCP connection to ports 22, 80, 443 and 445 and, on a network
  this machine is attached to, by the operating system's neighbour table and an echo
  request sent through the unprivileged socket, so a device there is found even when it
  filters every port. With that right, when a target is on no attached network, every
  target is sent a SYN to the same four ports, an echo request, an ACK to port 80 and a
  timestamp request, and a scan of no more ports than those probes (seven, or eight with
  a UDP scan's datagram) goes straight to its ports ([Discovery by packets RaadMap
  builds](#discovery-by-packets-raadmap-builds)); `--unprivileged` keeps it to
  connections. `-PR` names the neighbour table, which does not reach beyond the attached
  networks; `-PE`, `-PA`, `-PY`, `-PP` and `-PM` name the methods of packets. A host
  that answers none of the methods used looks down; use `-Pn`, or name ports it does
  answer with `--discovery-ports` (or `-PS`).
- **`-e` chooses the network for local discovery**, not the interface connections leave
  by: the operating system routes each connection.
- **The default pace is gentle.** 100 connections a second, where you may be used to
  more. `-T4` (1,000 a second) or `--rate` asks for more, and the pace then adapts to
  what the network answers.
- **Timing templates carry RaadMap's own values.** `-T0` to `-T5` run from slowest to
  fastest as you would expect, but the numbers behind them are in the table above, not
  another tool's.
- **Open ports only, unless asked.** Closed and filtered ports are counted, not listed.
  `--show-all` lists them.
- **The readable report on standard output**, as you are used to, and the other formats
  in the files you name. JSON lines are RaadMap's own complete format: `-oJ FILE`, or
  `-oJ -` to pipe them to another program.
- **Vulnerability matching is built in and offline.** There is no script to run: a scan
  matches against the local index when you have built one, and `--no-vuln` turns that
  off.
- **Three depths of identification.** `--version-intensity` is accepted and mapped onto
  them: 0 to 2 light, 3 to 8 standard, 9 full.
- **`-A` means every detail RaadMap has.** That is full-depth identification and the
  reason for each state. It does not include operating system detection by network
  stack, scripts or route tracing.
- **The operating system** shown is what the host's services state about themselves (a
  banner that names a distribution, for example), not a measurement of its network
  stack.
- **`--scan-delay`** is read as a rate: `100ms` is ten connections a second.
  `--max-scan-delay` is read the same way, as the slowest pace the scan may be brought
  to.
- **The wait for a TCP port adapts to each host, and no port is settled on a
  shortened wait.** `--initial-rtt-timeout` and `--min-rtt-timeout` bound the adaptive
  wait, with `--timeout` (or `--max-rtt-timeout`) as its ceiling, and a port is never
  called filtered or `open|filtered` before it has been waited for the whole
  `--timeout`. A UDP port is waited for the whole `--timeout` unless you give one of
  the two bounds.
- **`--resume` takes RaadMap's own JSON lines** (`-oJ`), which carry what continuing
  needs. The readable report and the line form do not, and are refused.
- **`--append-output` never writes a second XML document** into a file; an XML file
  that already holds one is refused.
- **`-iR` is refused.** RaadMap scans the targets you name and never addresses picked
  at random.

## Recipes

```sh
# The 1000 most common ports of this machine, services identified
raadmap 127.0.0.1

# The same, as fast as a reliable local network allows, with progress every 5 seconds
raadmap -T4 --stats-every 5s 127.0.0.1

# Every port, then every detail of what is open
raadmap -p- -T4 -A 127.0.0.1

# A few ports on IPv4 and IPv6 loopback, written in every format
raadmap -p 22,80,443,5432 -oA scan 127.0.0.1 ::1

# The 100 most common UDP ports of this machine
raadmap -sU 127.0.0.1

# TCP and UDP ports in one run
raadmap -sU -sT -p U:53,123,161,T:22,80,443 127.0.0.1

# Every state of a few UDP ports, with the reason for each
raadmap -sU --show-all --reason -p 53,69,123,161 127.0.0.1

# Which addresses of a block are up; no port is scanned
raadmap -sn 127.0.0.0/30

# Every device on the networks this machine is attached to, with its hardware address
raadmap --local-network

# The same on one interface, with a third pass for devices slow to wake
raadmap --local-network -e en0 --discovery-passes 3

# What a local network discovery would cover, without sending anything
raadmap -sL --local-network

# Check what a scan would cover, without sending anything
raadmap -sL -iL hosts.txt --exclude 127.0.0.3

# Open ports only, no identification, as JSON lines for another program
raadmap --identify=false -p 1-1024 -q -oJ - 127.0.0.1 | jq -r 'select(.port) | .port'

# The readable report in full detail on the screen, and JSON lines in a file
raadmap -v -p 22,80,443 -oJ scan.jsonl 127.0.0.1

# Mail and file transfer ports, listening to each greeting and sending nothing after it
raadmap --no-capability-questions -p 21,25,110,143,587 127.0.0.1

# Every port in every state with the reason for each, for a firewall review
raadmap -p 20-25,80,443 --show-all --reason 127.0.0.1

# Gently, for a fragile host: five connections a second, three tries for a silent port
raadmap -T1 --retries 3 -p 1-1024 127.0.0.1

# Scan a host that answers on none of the discovery ports
raadmap -Pn -p 8000-8100 127.0.0.1

# Carry on a scan that was stopped with Ctrl-C, from the JSON lines it wrote
raadmap --resume scan.jsonl

# A filtered host on a fast network: wait for each silent port only as long as its answers take
raadmap --initial-rtt-timeout 500ms --min-rtt-timeout 100ms 127.0.0.1

# Resolve the targets through a DNS server of your choosing
raadmap --dns-servers 127.0.0.1 localhost

# An XML report that a browser shows as a page
raadmap -oX scan.xml --stylesheet raadmap.xsl 127.0.0.1

# Add tonight's run to the files of the week
raadmap --append-output -oN week.txt -oJ week.jsonl 127.0.0.1

# See what a service was asked and what it answered
raadmap --version-trace -p 22 127.0.0.1

# The interfaces and routes of this machine
raadmap --iflist

# Give up on any host that takes more than ten minutes, and say what was left untested
raadmap --host-timeout 10m -p- 127.0.0.0/30
```
