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
   operating system's neighbour table.
2. Tries the 1000 most common TCP ports, at no more than 100 new connections a second.
3. Tries once more every port that gave no answer.
4. Identifies the service, product and version behind each open port.
5. Looks up the name the address resolves back to.
6. Gives each product its identifiers and, when a local vulnerability index has been
   built, checks its version against the published vulnerabilities in it. This reads
   files on this machine only.
7. Writes the readable report to standard output when the scan ends.

Everything RaadMap sends is something an ordinary client sends: a TCP connection, a
TLS handshake, a request such as `GET /`, an echo request, an empty datagram. It never
signs in, never changes data and needs no special privileges.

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
| A port marked as TCP | `T:80` | The same as `80`; every port RaadMap scans is TCP |

An item marked as a UDP or SCTP port (`U:53`, `S:9`) is refused: RaadMap scans TCP
only.

**Which ports are "most common"** is RaadMap's own judgement. The first hundred are
ranked by how widely each service is deployed, beginning with the web, remote access,
mail, file sharing and databases; the next nine hundred are further registered services
and then the lowest-numbered system ports. `internal/ports/sets.go` gives the reason for
every port in the sets. The ranking is not taken from any other scanner's data.

Ports are always tried in ascending order. Across several hosts RaadMap tries one port
on every host of a group before moving to the next port, so consecutive connections go
to different hosts.

<!-- generated: options-ports. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-p PORTS`, `--ports PORTS`

Ports to scan: numbers, ranges and named sets separated by commas (22,80,8000-8100). "-" or "all" is every port; "-1024" and "60000-" are open-ended ranges; top100, top1000 and topN are the N most common.

- Default: `top1000`
- Example: `raadmap -p 22,80,8000-8100 127.0.0.1`

#### `--top-ports N`

Scan the N most common ports, by RaadMap's own ranking.

- Default: none
- Example: `raadmap --top-ports 50 127.0.0.1`

#### `-F`, `--fast`

Scan the fast set: the 100 most common ports.

- Default: off
- Example: `raadmap -F 127.0.0.1`

#### `--exclude-ports PORTS`

Never connect to these ports, written like -ports. Host discovery leaves them alone too.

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
machine is attached to (below).

- Discovery never costs a port its turn. If a discovery port is also on the list of
  ports to scan, what discovery saw is the port's result and it is not tried again.
- Discovery is left out when it would save nothing: when the scan itself tries no more
  ports on each host than discovery would.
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

A target elsewhere is found as before, by connection alone. For each host found on an
attached network the report gives its hardware address, the interface it was seen on
and how it was found, and closes with a table of the devices
([OUTPUT.md](OUTPUT.md), section 6). When the scan itself tries so few ports that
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
| `-PE` | On attached networks only: one echo request to each address, then the neighbour table. Refused, with the reason, where the system does not allow echo requests in an address family the run reaches |
| `-PR` or `-PE` with `-PS` | The connections, then the methods named. A target that is not on an attached network is found by connection alone, and a note names it |

`-PR` and `-PE` find devices through the neighbour table and the local network, so a
run that names them without `-PS` refuses a target that is not on an attached network
before it sends anything. Named with `-PS` they accept such a target, which the
connections reach, and send it nothing themselves: a note names the targets they do not
apply to, this machine's own addresses among them. The datagram of `-PR` is empty and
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

Nothing here needs root, and nothing builds a packet by hand. Sending address
resolution requests directly, which does need privileges, is not implemented yet and
`--privileged` is refused. [DISCOVERY.md](DISCOVERY.md) explains the methods, what each
operating system allows, and where they fall short.

**Reverse names.** For each host that is up, RaadMap asks the operating system's
resolver which names the address resolves back to. `-n` asks for none and `-R` asks for
every target, up or not. Lookups run beside the scan and never delay it; each waits at
most `--reverse-timeout`, and after five timeouts in a row RaadMap stops asking, so a
resolver that does not answer cannot slow a large scan. A reverse name comes from
whoever controls the address's reverse zone, so it is treated as untrusted: only
well-formed host names are kept, at most eight an address.

<!-- generated: options-discovery. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-Pn`, `-P0`, `-PN`, `--skip-discovery`

Scan every target without first checking that it answers. Slower on empty address space, but finds hosts that answer on none of the discovery ports.

- Default: off
- Example: `raadmap -Pn 127.0.0.1`

#### `-sn`, `-sP`, `--discovery-only`

Find which hosts are up and stop: no port is scanned.

- Default: off
- Example: `raadmap -sn 127.0.0.0/30`

#### `--discovery-ports PORTS`

Ports host discovery connects to. A host that accepts or refuses a connection on any of them is up.

- Default: `22,80,443,445`
- Example: `raadmap --discovery-ports 22,3389 127.0.0.0/30`

#### `-PS[PORTS]`

The same as -discovery-ports, with the list joined on (-PS22,443); alone it keeps the default ports. RaadMap completes each connection and closes it.

- Default: none
- Example: `raadmap -PS22,3389 127.0.0.0/30`

#### `--local-network`

Find the devices on the networks this machine is directly attached to and stop: no port is scanned. With no target it covers every attached network in a private or link-local range and asks the IPv6 all-nodes group of each; targets narrow it to the addresses named. Each pass sends an address one datagram or one connection attempt, and the hardware address the operating system then resolves shows a device even when it filters every port. It needs no special privileges.

- Default: off
- Example: `raadmap --local-network 127.0.0.0/30`

#### `-PR`, `--discovery-neighbours`

Find hosts on attached networks through the neighbour table: each address is sent one empty datagram, and the hardware address the operating system then resolves shows the device. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option the table is still read, after the connection attempts.

- Default: off
- Example: `raadmap -sn -PR 127.0.0.1`

#### `-PE`, `--discovery-echo`

Find hosts on attached networks by an echo request, sent through the socket an unprivileged program may open. It is refused, with the reason, where the system does not allow that. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option an echo request is still sent where the system allows it, after the connection attempts.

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

Resolve names with the operating system's resolver. RaadMap always does; the option is accepted so existing command lines keep working.

- Default: `always on`
- Example: `raadmap --system-dns localhost`

#### `--reverse-timeout TIME`

Longest wait for one reverse name lookup.

- Default: `2s`
- Example: `raadmap --reverse-timeout 500ms 127.0.0.1`
<!-- end generated: options-discovery -->

## Scanning and service identification

RaadMap scans by opening an ordinary TCP connection to each port. Every port ends in
one of three states, each with the reason it was given:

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

**Identification** follows for every open port: RaadMap waits for a greeting, sends the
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

`-A` turns on every kind of detail RaadMap has: the `full` depth and the reason for
each state in the readable report. An explicit `--depth` or `--port-budget` given with it
still wins. Because people who know `-A` from another tool may expect more of it, the run
starts with a note that says what it brings here and what it does not.

<!-- generated: options-identify. Do not edit by hand: see internal/cli/reference_test.go -->
#### `-sT`, `--connect`

Scan by opening an ordinary TCP connection to each port. It is the only kind of scan RaadMap makes, and needs no special privileges.

- Default: `always on`
- Example: `raadmap -sT 127.0.0.1`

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

Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port's state. It does not add operating system detection by network stack, scripts or route tracing, which RaadMap does not have.

- Default: off
- Example: `raadmap -A -p 22,80,443 127.0.0.1`

#### `--no-capability-questions`

Send nothing on a connection a server opened with a greeting. By default a mail or file transfer server that greets is asked the one question its protocol defines for learning what it supports (EHLO for SMTP, FEAT for FTP, CAPA for POP3, CAPABILITY for IMAP) and is then told goodbye; none of the four needs a sign-in or changes anything on the server. With this option the greeting alone is recorded, and the extra information read from the reply is not reported.

- Default: off
- Example: `raadmap --no-capability-questions -p 21,25,110,143 127.0.0.1`

#### `--user-agent TEXT`

User-Agent sent with HTTP probes.

- Default: `RaadMap/<version> (+https://github.com/cortextrace/raadmap)`
- Example: `raadmap --user-agent lab-scan/1.0 127.0.0.1`

#### `--db DIR`

Load fingerprints from the directory DIR instead of the database built into the program.

- Default: none
- Example: `raadmap --db ./fingerprints 127.0.0.1`

#### `--unprivileged`

Run without special privileges. RaadMap always does; the option is accepted so existing command lines keep working.

- Default: `always on`
- Example: `raadmap --unprivileged 127.0.0.1`
<!-- end generated: options-identify -->

## Timing and speed

**The rate** is the most new connections RaadMap opens each second, the connections of
service probes included. The default is 100, which is gentle on purpose. The ceiling is
10,000, a guard against a typing slip.

**The pace adapts.** A scan asked for more than 100 a second starts at 100 and doubles
its pace every tenth of a second while connections keep being answered. When more
connections go unanswered than before, it halves the pace. If that helps, the lower pace
stays; if slowing down twice changes nothing, the silence is a filter rather than a
network that cannot keep up, and the earlier pace returns. `--min-rate` sets the pace
the scan never falls below, and making it equal to `--rate` fixes the pace. `-vv` shows
every change of pace with its reason. [PERFORMANCE.md](PERFORMANCE.md) says how to
tune the pace and how to measure it on your own machine.

**Attempts in flight.** A port that never answers holds its connection attempt for the
whole `--timeout`. To keep the rate up against such ports RaadMap allows rate times
timeout attempts in flight at once (never fewer than 50, never more than 8192, and never
more than this machine's limit on open files leaves room for). When the limit on open
files is what holds a scan back, RaadMap says so before it starts.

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

Longest wait for a port to answer a connection attempt. A port silent for this long is filtered.

- Default: `2s`
- Example: `raadmap --timeout 800ms 127.0.0.1`

#### `--retries N`, `--max-retries N`

Try a silent port N more times before calling it filtered. A port that refuses is never retried: a refusal is an answer.

- Default: `1`
- Example: `raadmap --retries 3 127.0.0.1`

#### `--retry-sample N`

In each retry round, try N of a host's silent ports first; when none answers, take the rest as filtered without trying them. 0 retries every silent port.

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
| JSON lines | `-oJ FILE` | One JSON object for each reported port, then one for each host |
| All four | `-oA BASE` | `BASE.txt`, `BASE.xml`, `BASE.grep` and `BASE.jsonl` |

[OUTPUT.md](OUTPUT.md) describes the layout of each format and every field.

- When results go to files, the readable report is still shown on standard output, so a
  person running the scan sees what was found. `-q` leaves it out.
- `-` as the file name sends that format to standard output in place of the readable
  report: `-oJ -` for JSON lines, `-oX -` for XML, `-oG -` for the line form. Standard
  output can carry one format, and a file one format.
- Every file is created before the scan starts, so a path that cannot be written stops
  the run at once rather than after the scan.
- Every format is written when the scan ends, from the same finished results, through
  the same writer (`output.WriteReport`), so a fact in one is in the others. The one
  exception is JSON lines with `--no-vuln`, below.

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
report, the JSON lines and the XML; the default is 50 and `0` lists every match. A limit
keeps every match known to be exploited, even beyond N, and then the highest scores.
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
written ([OUTPUT.md](OUTPUT.md), section 1), so the report can be printed on a terminal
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

#### `-oA BASE`, `--output-all BASE`

Write every format at once: BASE.txt, BASE.xml, BASE.grep and BASE.jsonl.

- Default: none
- Example: `raadmap -oA scan 127.0.0.1`

#### `--open`

Report open ports only. This is the default; the option states it.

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

List at most N vulnerabilities for one port, in the readable report, the JSON lines and the XML. Every match known to be exploited is listed whatever the limit; the rest of the room goes to the highest scores. Each port still says how many matched in all, and a closing note says how many the limit left out. 0 lists every match.

- Default: `50`
- Example: `raadmap --vuln-limit 0 -oJ scan.jsonl 127.0.0.1`

#### `--reason`

Add a REASON column to the readable report, saying why each port is in its state, and say what shows that each host is up. The other formats carry the reason whether or not this is given.

- Default: off
- Example: `raadmap --reason 127.0.0.1`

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

#### `--stats-every TIME`

Print a progress line on standard error every TIME.

- Default: none
- Example: `raadmap -p- --stats-every 10s 127.0.0.1`
<!-- end generated: options-output -->

## Other

<!-- generated: options-other. Do not edit by hand: see internal/cli/reference_test.go -->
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
| `--local-network` |  |  |  |
| `--discovery-neighbours` | `-PR` |  |  |
| `--discovery-echo` | `-PE` |  |  |
| `--interface` | `-e` |  | `NAME` |
| `--discovery-passes` |  |  | `N` |
| `--no-reverse` | `-n` |  |  |
| `--reverse-always` | `-R` |  |  |
| `--system-dns` |  |  |  |
| `--reverse-timeout` |  |  | `TIME` |
| `--connect` | `-sT` |  |  |
| `--identify` | `-sV` |  |  |
| `--depth` |  |  | `DEPTH` |
| `--version-light` |  |  |  |
| `--version-all` |  |  |  |
| `--version-intensity` |  |  | `0-9` |
| `--all-detail` | `-A` |  |  |
| `--no-capability-questions` |  |  |  |
| `--user-agent` |  |  | `TEXT` |
| `--db` |  |  | `DIR` |
| `--unprivileged` |  |  |  |
| `--timing` | `-T` |  | `0-5` |
| `--rate` |  | `--max-rate` | `N` |
| `--min-rate` |  |  | `N` |
| `--scan-delay` |  |  | `TIME` |
| `--concurrency` |  | `--max-parallelism` | `N` |
| `--min-concurrency` |  | `--min-parallelism` | `N` |
| `--identify-concurrency` |  |  | `N` |
| `--timeout` |  | `--max-rtt-timeout` | `TIME` |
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
| `--output-all` | `-oA` |  | `BASE` |
| `--open` |  |  |  |
| `--show-closed` |  |  |  |
| `--show-filtered` |  |  |  |
| `--show-all` |  |  |  |
| `--no-vuln` |  |  |  |
| `--vuln-limit` |  |  | `N` |
| `--reason` |  |  |  |
| `--verbose` | `-v` |  | may be repeated |
| `--debug` | `-d` |  | may be repeated |
| `--quiet` | `-q` |  |  |
| `--stats-every` |  |  | `TIME` |
| `--version` | `-V` |  |  |
| `--help` | `-h` |  |  |
<!-- end generated: spellings -->

Four of these are accepted although they change nothing, because they ask for what
RaadMap always does: `-sT` (it only scans by connection), `-r` (ports are always taken
in order), `--unprivileged` (it never needs privileges) and `--system-dns` (it always
uses the operating system's resolver). Asking for the opposite, for example
`--in-order=false`, is refused.

## What RaadMap refuses, and why

Some spellings are recognised and refused. The refusal names the option and gives the
reason, and the exit code is 2. There are three kinds:

- **Not implemented yet.** Features RaadMap means to have. Until one exists its option
  is refused, so a script never believes it ran a scan it did not run.
- **Not available.** Things RaadMap does not do and makes no promise of, mostly because
  they need packets built by hand where RaadMap opens ordinary connections.
- **Out of scope.** Every option whose purpose is to keep a scan from being seen or
  traced by the people defending a network: decoys, forged sources, fragmented or
  hand-altered packets, relays through other machines. RaadMap is for assessing systems
  you are authorised to assess, and an authorised scan has no need to hide. These will
  not be added.

<!-- generated: refused. Do not edit by hand: see internal/cli/reference_test.go -->
**Not implemented yet**

| Spellings | What they ask for | What RaadMap offers |
|---|---|---|
| `-sS` | half-open (SYN) scanning | RaadMap scans by ordinary TCP connection (-sT), which needs no special privileges |
| `-sU` | UDP scanning |  |
| `-O`, `--osscan-guess`, `--osscan-limit`, `--fuzzy`, `--max-os-tries` | operating system detection by network stack | RaadMap reports the operating system a service itself states, in each record's "os" field and each host's "os" list |
| `-sC`, `--script`, `--script-args`, `--script-args-file`, `--script-help`, `--script-trace`, `--script-updatedb` | scripts |  |
| `--privileged` | modes that need special privileges | Local network discovery (-local-network, -PR, -PE) needs no special privileges |

**Not available**

| Spellings | What they ask for | What RaadMap offers |
|---|---|---|
| `-sA`, `-sW`, `-sM` | scans built from hand-made TCP packets | RaadMap scans by ordinary TCP connection (-sT), which needs no special privileges |
| `-sO` | IP protocol scanning |  |
| `-sY`, `-sZ` | SCTP scanning |  |
| `-sR` | a separate RPC scan; services are identified with -sV |  |
| `-PP`, `-PM` | host discovery by ICMP timestamp or address mask request | Host discovery uses ordinary TCP connections (-PS, -discovery-ports) and, on attached networks, the neighbour table and an echo request (-PR, -PE); -Pn skips it |
| `-PA`, `-PU`, `-PY`, `-PO`, `--send-eth`, `--send-ip`, `--discovery-ignore-rst` | host discovery with hand-made packets | Host discovery uses ordinary TCP connections (-PS, -discovery-ports) and, on attached networks, the neighbour table and an echo request (-PR, -PE); -Pn skips it |
| `--disable-arp-ping` | a switch for the neighbour table alone; name the methods you want with -PS, -PE and -PR, or skip host discovery with -Pn |  |
| `--traceroute` | route tracing |  |
| `--dns-servers` | a choice of resolver; names are resolved by the operating system's resolver |  |
| `--min-rtt-timeout`, `--initial-rtt-timeout` | an adaptive wait for each answer; it waits a fixed time set with -timeout |  |
| `--max-scan-delay`, `--defeat-rst-ratelimit`, `--defeat-icmp-ratelimit`, `--nsock-engine`, `--script-timeout` | this pacing control | Use -rate, -min-rate, -timeout and -retries, or a timing template (-T0 to -T5) |
| `--resume`, `--append-output` | resuming or adding to an earlier results file; each run writes its files afresh |  |
| `--stylesheet`, `--webxml`, `--no-stylesheet` | a stylesheet for its XML report |  |
| `-oS`, `-oM` | this output format; it writes -oN, -oX, -oG and -oJ |  |
| `--packet-trace`, `--iflist`, `--datadir`, `--servicedb`, `--versiondb`, `--version-trace`, `--port-ratio`, `--noninteractive`, `--allports` | this option |  |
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

- **One kind of scan.** RaadMap scans by ordinary TCP connection and needs no special
  privileges. Requests for other kinds of scan are refused, not quietly turned into a
  connection scan.
- **Host discovery needs no privileges.** It is by TCP connection and, on a network
  this machine is attached to, by the operating system's neighbour table and an echo
  request sent through the unprivileged socket, so a device there is found even when it
  filters every port. `-PR` and `-PE` name those two methods; they do not reach beyond
  the attached networks. A host elsewhere that answers a ping but none of the discovery
  ports looks down; use `-Pn`, or name ports it does answer with `--discovery-ports`
  (or `-PS`).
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

# Give up on any host that takes more than ten minutes, and say what was left untested
raadmap --host-timeout 10m -p- 127.0.0.0/30
```
