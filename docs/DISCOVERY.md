# Finding the devices on the local network

RaadMap can list every device on the networks the machine is directly attached to:
each device's address, its hardware address and the maker that address names, the
interface it was seen on, how it was found, and the names the device gives itself. It
needs no root, and it finds a device even when that device filters every port.

**Scan only networks you own or are authorised in writing to test.** A local network
discovery reaches every address of the networks it covers.

Contents: [Quick start](#quick-start) · [Why it works](#why-it-works) ·
[The ways a device is found](#the-ways-a-device-is-found) ·
[What a discovery sends](#what-a-discovery-sends) ·
[Which networks it covers](#which-networks-it-covers) · [IPv6](#ipv6) ·
[How fresh an answer is](#how-fresh-an-answer-is) ·
[What each operating system allows](#what-each-operating-system-allows) ·
[Inside an ordinary scan](#inside-an-ordinary-scan) ·
[Where it falls short](#where-it-falls-short) · [For developers](#for-developers) ·
[Sources](#sources)

## Quick start

```sh
# Every device on the networks this machine is attached to
raadmap --local-network

# What that would cover, without sending anything
raadmap -sL --local-network

# One interface only, and a third pass for devices slow to wake
raadmap --local-network -e en0 --discovery-passes 3

# This machine only: its loopback address answers like any device
raadmap --local-network 127.0.0.1

# The same facts for another program, as JSON lines
raadmap -q --local-network -oJ - 127.0.0.1
```

The report gives each address a heading and, at its end, one table of the devices.
This one is from the example [OUTPUT.md](OUTPUT.md) explains line by line, a run on the
scripted network of the documentation's laboratory; its addresses are reserved for
documentation and its makers are invented:

<!-- run on the scripted network, from "Devices on the local network", to "neighbour table.": raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```text
Devices on the local network
ADDRESS    HARDWARE ADDRESS   VENDOR            INTERFACE  LATENCY  FOUND BY               NAMES
192.0.2.1  00:00:5e:00:53:01  Example Networks  en0        1 ms     echo, neighbour-table  gateway.local
192.0.2.2  02:00:5e:00:53:2a  (set locally)     en0                 neighbour-table
192.0.2.3  00:00:5e:00:53:03  Example Networks  en0        1 ms     echo, neighbour-table  lab-printer.local, LABPRINTER
192.0.2.4  00:00:5e:00:53:04  Example Networks  en0                 neighbour-cache
4 devices listed; 3 answered during the scan, 1 did not and is known only from
this system's neighbour table.
```
<!-- /run -->

[REFERENCE.md](REFERENCE.md) describes the options (`--local-network`, `-e`, `-PR`,
`-PE`, `--discovery-passes`), and [OUTPUT.md, section 6](OUTPUT.md#6-devices-on-the-local-network), every field in
every format.

## Why it works

Two machines on the same network do not talk by IP address alone. Before the first
packet can leave, the sender must learn the hardware address of the receiver, and it
asks the whole network for it: "who has this address?" (ARP for IPv4, RFC 826;
neighbour discovery for IPv6, RFC 4861). The device that has the address answers. It
answers whatever its firewall does with its ports, because without that answer nothing
could reach it at all, not even the traffic it wants.

The operating system keeps each answer in its **neighbour table**, and any program may
read that table. So RaadMap does not need to send those questions itself, which takes
root. It sends each address something ordinary, which makes the operating system ask,
and then reads what the system learned. A device that answered is there, and its
hardware address is in the table.

## The ways a device is found

The report says how each device was found, in these words:

| Word | The device | What it proves |
|---|---|---|
| `neighbour-table` | answered address resolution: the system resolved its hardware address during the scan, or confirmed it within the minute before | It is there, even if every port is filtered |
| `echo` | answered an echo request (a ping) | It is there, and how quickly it answers |
| `datagram` | answered an empty datagram by saying that nothing listens on that port | It is there, and how quickly it answers |
| `connection` | accepted or refused a TCP connection | It is there, and how quickly it answers |
| `multicast` | answered a request sent to the group of all IPv6 nodes | It is there and speaks IPv6 |
| `neighbour-cache` | gave no answer during the scan, but the system still held its hardware address from earlier | It was there recently and may have left. This alone never counts a device as up |

A device usually shows more than one: a router that answers a ping is `echo,
neighbour-table`. A telephone that drops everything it is sent is `neighbour-table`
alone, with no latency, because nothing that can be timed came back.

## What a discovery sends

A discovery works in **passes**, two by default (`--discovery-passes`). A pass sends
each address that has not answered yet exactly one thing:

| Pass | What is sent | Why |
|---|---|---|
| First, third, ... | One echo request, where the system lets an unprivileged program send one. Otherwise one empty UDP datagram to the discard port, 9 | Either makes the system resolve the address. The echo request is answered by most devices; the datagram is answered by a device that runs nothing on that port, which is nearly all of them |
| Second, fourth, ... | One TCP connection attempt to one discovery port: 22, then 80, 443 and 445 on later passes (`--discovery-ports` names others) | A device that missed the first question gets a second, and one that answers neither of the others may still refuse a connection |

With `--discovery-passes 1` there is no second pass, so no connection attempt is made
at all, and what the run says of itself (`-v`: the line at its start, and the line for
each address that is down) names only what it tried.

After each pass RaadMap reads the neighbour table. What keeps it gentle:

- **One thing an address a pass**, never two, and an address that has answered is sent
  nothing more.
- **The rate limit of the scan applies**: 100 a second by default, set with `--rate` or
  a timing template (`-T0` to `-T5`).
- **Nothing is sent to an address no device can hold**: the network address and the
  broadcast address of a block, and this machine's own addresses.
- **An address that holds no device costs the network one question and no more.** The
  datagram or connection attempt for it never leaves this machine, because there is no
  hardware address to send it to; only the system's "who has this address?" does.
- **Addresses are taken 256 at a time**, so the system's neighbour table, which is
  small, never has more than that in question at once.
- **The datagram carries no data.** The discard service (RFC 863) throws away whatever
  it is sent, by definition, so a device that does run it loses nothing either. The
  echo request carries the seven letters `RaadMap`: a request that has nothing to hide
  may say who sent it.

**Names come after, and only in a run that scans no port.** Once the passes are done,
a local network discovery (and `-sn`) asks each device that answered what it calls
itself, sixteen devices at a time, each after its turn in the rate limit of the scan.
A device is asked four ways, each once:

| Source | What is sent | What it gives |
|---|---|---|
| `reverse-dns` | Nothing to the device: the system's resolver is asked which names the address resolves back to | The names the address resolves back to |
| `mdns` | One datagram to the device's port 5353 (multicast DNS, RFC 6762) | The name the device claims for its address, and the service types it announces |
| `netbios` | One datagram to the device's port 137 (RFC 1002), IPv4 only | The device's NetBIOS name and its workgroup or domain |
| `upnp` | One search datagram to the device's port 1900 and, if it answers, one HTTP request for the description it points to | The device's friendly name, its maker and its model |

So a device is sent at most three datagrams and one HTTP request, at its own address
and nowhere else: never to a multicast or broadcast address, and never to another host
its answer points at. `-n` leaves the first source out, as it leaves out every reverse
lookup of a run. The three questions put to the device itself belong on a local
network: a device with a public address is asked them only when you named it, or its
range, as a target. Every answer is the device's own choice of words, and is cleaned
and bounded before it is reported.

`--exclude-ports` holds here as everywhere else. A source whose datagram goes to a UDP
port you excluded is not asked, the empty datagram of the passes is not sent when the
discard port is excluded, and a UPnP description is fetched only from a TCP port that
is neither excluded nor fragile (see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)): the
port the device's answer names is held to the same rules as every port RaadMap
chooses. The device is still reported; only that question is left out.

An ordinary scan of ports asks none of this: it reports the hardware address and its
maker, which cost the network nothing, and sends a device nothing more for the sake of
its name.

**The maker costs the network nothing.** The first part of a hardware address names
the organisation its block is assigned to, in lists the IEEE publishes. RaadMap looks
the address up in a copy of those lists on this machine, which you download once with
`raadmap vendor update` ([VENDORS.md](VENDORS.md)); a scan never downloads anything.
Without a copy the report still gives every hardware address, and closes with a note
that says how to get one. An address that was set by software or randomised for
privacy names no maker, with or without a copy. A row of the neighbour table whose
hardware address is a group address (the row of a network's broadcast address, or of a
multicast address the system sends to) is no device, and is not reported.

At the default pace a network of 254 addresses takes some ten seconds: about two and a
half to send each of the two passes, and after each the time an answer may take
(`--timeout`, two seconds by default).

## Which networks it covers

A network is **attached** when the machine reaches its devices without a router: the
block of addresses of each network interface that is up and resolves hardware
addresses. A tunnel or a virtual private network that joins two machines point to point
has no neighbours and is left out.

With no target, `--local-network` covers every attached network that lies wholly in a
range set aside for private use (RFC 1918), link-local use (RFC 3927) or unique local
use (RFC 4193). **A network of public addresses is never swept unless you name it**: a
machine can be attached to a network that is not its owner's to scan, and nobody should
sweep one by leaving an argument out. A note says which networks were left out and how
to include one.

- `-e NAME` keeps the discovery to one interface.
- Targets narrow it to the addresses named. Each must be on an attached network: the
  neighbour table holds no device beyond a router, so a target elsewhere is refused
  before anything is sent.
- `--max-targets` bounds it as it bounds any scan (65,536 addresses by default), and
  `--exclude` is honoured. A machine whose private networks together hold more than
  that (an office network beside the /16 of a container bridge, say) is told which
  networks they are and how to go on: keep the discovery to one interface with `-e`,
  name the range to sweep, or raise the limit.
- `-sL --local-network` lists the addresses it would cover and sends nothing.

**A discovery that finds no address is refused**, as a mistake in the command line
(exit status 2): with no target named, no private IPv4 network to sweep and no IPv6
device that answered or was known, there is nothing to report on. It is refused only
after it has asked the IPv6 all-nodes group, and that request waits until the output
files are open ([IPv6](#ipv6)). So a file named with an output option exists by then,
and is empty; the message says that the files the run named hold no hosts. A run that
named no file is told nothing about files.

When the search could not read the neighbour table, the refusal says so, with the
reason: the devices the system already knew of were not looked for, and that may be
why nothing was found. It then says only that no IPv6 device answered, not that none
was known. When the table was read with rows passed over, the refusal says that too.
A refused run writes no report and `-q` silences the notes, so the refusal is the one
place left to say it.

The loopback addresses are this machine itself. They have no hardware address, but
they answer an echo request and a datagram like any device, so `--local-network
127.0.0.1` is a safe way to see the report before pointing it at a network.

## IPv6

An IPv6 network is far too large to try address by address. Instead RaadMap sends one
echo request to the group every IPv6 node on a link listens to (`ff02::1`, RFC 4291),
on each interface it covers, where the system allows echo requests. A node that answers
must first resolve this machine's address, and in doing so tells the system its own
hardware address, which RaadMap then reads from the neighbour table. The IPv6
neighbours the system already knows of on those interfaces are added as well.

Each device found this way becomes an address of the discovery like any other, with its
link-local address written with its interface (`fe80::1%en0`). `-6` leaves IPv4 out.
**`-4` leaves IPv6 out altogether: the request to the group is IPv6 traffic, so a run
kept to IPv4 does not send it.**

The request is the one thing a discovery sends before its passes begin. It waits until
everything that can stop a run without the network has been checked (the options, the
targets you named, the output files), and then for its turn in the rate limit of the
scan, so a run that cannot write its results sends nothing at all.

**What a run finds for itself can never stop it.** Whoever answers the group chooses
the address the answer comes from, and the neighbour table may hold a device of a
block this machine has no address in. You typed none of those addresses, so none of
them is refused the way a target on another network is. An address is added only when
all of this holds, and is otherwise left out and counted in a note:

| An address that is | Is |
|---|---|
| link-local or unique local, on a network this machine is attached to, heard on the interface that was asked | added |
| public, on an attached network | left out; name it as a target to include it |
| on no network this machine holds an address in | left out: the neighbour table holds no device beyond an attached network |
| an answer that arrived on another interface than the one asked | ignored |
| past `--max-targets` | left out |

**Where an answer arrived is asked of the socket, not guessed from the address.** A
link-local address says which interface it belongs to; any other address does not. So
RaadMap asks the socket to hand over, beside every answer, the interface it came in on
(the packet information of RFC 3542, which any program may ask of its own socket), and
ignores an answer of any kind of address that came in on a link that was not asked. On
a system that hands no interface over, only the check a link-local address allows is
left, and an answer from another kind of address is kept when its address is on a
network of the link that was asked.

Two kinds of interface are asked only when you name them with `-e`: one that carries
nothing but a link-local address, such as a peer-to-peer wireless link, and one whose
other networks hold public addresses only, such as a hosting provider's. The second is
the rule of the section above again: a link that may not be yours is not questioned
because an argument was left out.

Not every device answers the group: some systems ignore echo requests sent to it. Those
appear only if the system already knew them.

## How fresh an answer is

A neighbour table is a memory, and it remembers a device for a while after the device
has gone: twenty minutes on macOS by default. RaadMap therefore tells an answer given
now from an entry held from earlier:

- A device **answered** when the system resolved its hardware address during the
  discovery, or confirmed it within the minute before the discovery began.
- An entry older than that, for a device that answered nothing else, is reported as
  `neighbour-cache`. The address is not counted as up; its hardware address and maker
  are still shown, and the report says the device was on the network recently.
- An entry an administrator set by hand says nothing about whether the device is there,
  and is ignored.

How RaadMap knows the age depends on the system. Linux says, for each entry, how long
ago it was confirmed, and whether it is checking the entry at this moment; when it is,
RaadMap waits up to eight seconds for the check to end, confirmed or dropped. macOS
stamps each IPv4 entry with the moment it expires, which is the moment it was confirmed
plus the lifetime of an entry. Where a system gives no date (IPv6 on macOS, every entry
on the BSDs), RaadMap compares the table before and after: an entry that appeared or
changed during the discovery is an answer, one that was already there is held from
earlier.

## What each operating system allows

| System | Neighbour table | Echo requests without privileges |
|---|---|---|
| macOS | Read from the routing information base (route(4)), IPv4 and IPv6 | Always allowed. The socket names the interface each IPv6 answer arrived on (run on macOS 15) |
| Linux | Read over netlink (rtnetlink(7)), IPv4 and IPv6, with `/proc/net/arp` as the fallback for IPv4 where netlink is forbidden. The tests have run on Linux 6.12 against the machine's own addresses, and the parsers against recorded answers; a discovery of other devices from a Linux machine has not been run yet | Allowed for the groups named in `net.ipv4.ping_group_range`. Many distributions name every group; the kernel's own default names none. An answer to the request to the all-nodes group is delivered to the unprivileged socket, and the socket names the interface it arrived on (both checked with the machine's own answer on Linux 6.12; see [For developers](#for-developers)) |
| FreeBSD, NetBSD, OpenBSD, DragonFly BSD | The same interface as macOS. It is compiled for these systems and has not been run on one | Where the system offers the unprivileged socket. Whether it names the arrival interface there has not been run |
| Windows | Not supported | Not supported |

**What the Linux evidence is.** Every Linux run so far was made in a container with no
network at all: on its loopback interface, and on a dummy interface made for the test,
which leads nowhere and on which only the machine itself can answer. Those runs prove
how the kernel and the socket behave: the table is read over netlink, an echo request is
sent and its answer read, an answer to the all-nodes group is delivered, and the socket
names the interface an answer came in on. None of them is a discovery of other devices
from a Linux machine. The project accepts the dummy interface run as its evidence for
Linux.

Where echo requests are not allowed, RaadMap sends the empty datagram instead and
says nothing: the discovery is as complete, only without a latency for devices that
answer neither. Asking for echo requests by name, with `-PE`, is refused there, with
the reason; on Linux the message gives the range in force. IPv4 and IPv6 have a socket
each, which a system allows or refuses separately, so `-PE` is refused when echo
requests cannot be sent in an address family the run reaches, and the message names
the family: a run of IPv6 addresses is not served by a system that allows them for
IPv4 alone.

Where the neighbour table cannot be read, `--local-network` and `-PR` are refused, with
the reason. A run that did not ask for the table by name (an ordinary scan, or `-PE`)
goes on and finds hosts by their answers alone: a connection, an echo request. A device
that answers none of those is then missed, so the run says that the table could not be
read, on the screen and in its report ([Where it falls short](#where-it-falls-short)).

## Inside an ordinary scan

You do not have to ask for any of this. When a scan's target is on an attached
network, host discovery reads the neighbour table after its connection attempts and
sends one echo request where allowed. A device that filters the discovery ports, which
a scan would otherwise take to be down, is then found and scanned, and its hardware
address is in the report. The device is not asked for its names; `-sn` and
`--local-network` do that. Targets elsewhere are found by connection, as before, or,
in a run that has the right to send packets of RaadMap's own making and named no
method of discovery, by a SYN to ports 22, 80, 443 and 445, an echo request, an ACK
to port 80 and a timestamp request ([REFERENCE.md](REFERENCE.md#discovery-by-packets-raadmap-builds)).

Name `-PR` beside `-PS` and a target elsewhere is still accepted, because the
connections reach it. The neighbour table says nothing of such a target, and an option
is never dropped in silence: a note names the targets it does not apply to (the first
few, and how many more), and says the same of this machine's own addresses. On a
machine attached to no network the note says that the option applies to no target.
`-PE` reaches a target elsewhere in another way: it sends it an echo request of
RaadMap's own making, which needs the right to send such packets
([REFERENCE.md](REFERENCE.md#discovery-by-packets-raadmap-builds)). On an attached
network it keeps to the unprivileged echo request described on this page.
[REFERENCE.md](REFERENCE.md), "Host discovery and names", has the table of what each
option changes.

## Where it falls short

- **It sees one network deep.** A device behind a router has no entry in this machine's
  neighbour table. It is found by connection, or not at all.
- **The operating system asks the questions.** How often it repeats one is its own
  affair: Linux asks three times a second apart before giving up (arp(7)), another
  system may ask once. A device that is asleep and misses them is found by a later pass
  or not at all; `--discovery-passes` raises the number.
- **An entry held from earlier cannot always be checked again.** Linux checks an old
  entry when it is used, and RaadMap waits for the result. macOS goes on using an
  entry until it expires, so a device that answers no echo request and was last
  confirmed more than a minute ago is reported as `neighbour-cache`, whether or not it
  is still there.
- **A row of the neighbour table that cannot be read is passed over.** On macOS and the
  BSDs each device is one message of the routing information base, and in Linux's text
  table (`/proc/net/arp`, the fallback where netlink is forbidden) each device is one
  line. A row in a form this build does not know is left out and counted, and the rest
  of the table is read. A device in such a row is found by its other answers or not at
  all. Only a table of which no row can be read is refused, as one RaadMap cannot
  read. Linux's netlink table is read attribute by attribute, and an entry that
  describes no device is left out without a count.
- **A neighbour table that cannot be read at all leaves the answers alone.** That is
  the case on a system RaadMap has no reader for (Windows, today), and where the system
  refuses the reading. A run that asked for the table by name is refused. Any other run
  goes on: a device that answers a connection, an echo request or a datagram is found
  as ever, and a device that answers none of them, which the table would have shown, is
  missed. In a search for IPv6 devices the ones the system already knew of are not
  added to those that answered the all-nodes request. On a system RaadMap has no
  reader for, the message at the start of a run (`-v`) does not list the neighbour
  table among what host discovery tries: the build cannot use it and does not announce
  it. Where the system refuses the reading, the message does list it, since that is
  known only once the table has been tried.
- **Both are said, on the screen and in the report.** A table read in part, or not at
  all, can cost the result a device, and nothing about the hosts it does list would
  show it. So RaadMap says it twice.

  *While it runs*, in a note on standard error, whether or not `-v` was given (`-q`
  silences it, as it does every note). The second is said once and ends with the reason
  the system gave. The first gives its number as "at least": a run reads the table many
  times, the note is printed at the first reading that passed rows over, and it is said
  again only if a later reading passes over more, with the larger number. The example
  of [OUTPUT.md, section 6](OUTPUT.md#6-devices-on-the-local-network), closes with the first, as its report states it:
  `Note: At least 2 row(s) of the neighbour table are in a form RaadMap could not read`.
  The second says that the neighbour table could not be read, so devices are found by
  their answers alone and a device that answers nothing RaadMap sends can be missed.

  A search for IPv6 devices that cannot read the table has a note of its own, which
  says what it costs there: the devices the system already knew of are not looked for,
  only those that answered the all-nodes request.

  *In the report*, because a note on the screen is gone when the scan ends and a report
  is often read by someone else. The readable report states it in a closing note, in
  the same words. The JSON lines and the XML document carry it as a caveat of the run:
  `neighbour-table-partial` with the number of rows, `neighbour-table-unread` with the
  reason a sweep could not read the table, or `ipv6-search-table-unread` with the
  reason the search for IPv6 devices could not ([OUTPUT.md, section 3](OUTPUT.md#3-json-lines)).

  The reason is the system's own text, and so is the name of an interface, which a
  note can carry and which every link-local address carries as its zone. On the
  screen, as in the readable report, a character a terminal could act on is written
  out (`\x1b`, `\n`) and never sent raw; the JSON lines keep the exact text. That holds
  for every line the scan command prints on standard error, whoever supplied its
  words: the notes of a plan, the messages of `-v`, the closing remarks and a refusal
  all leave through one writer that does it, so a refusal that repeats the reason a
  note gave shows it the same way. The list of `-sL` is written through it too. The
  vulnerability commands (`vuln`) and the vendor commands (`vendor`) print every line
  through the same writer.

  A reason can also be long. A note that runs past 500 characters is cut there and
  ends in `[...]`, at the same character on the screen and in the readable report; the
  JSON lines and the XML document keep it whole.

  A note and the report never say two different things of one fact: each caveat is the
  sentence of the note that was printed, and each of the two failures has a caveat of
  its own. A search that could not read the table says nothing of the sweeps after it,
  which read the table for themselves. So when they read it, the report does not say
  that devices were found by their answers alone.

  A run that named the table asks, before it starts, whether the table can be read at
  all. A failure of that reading leaves no caveat: nothing was looked for without the
  table, and the run is refused. Rows that reading passed over are kept like those of
  any other reading: they are noted, and they count towards the number in the caveat.
  That number is the most rows that any one reading of the table passed over, which
  is the number of the last note printed. The line form (`-oG`) carries no notes and
  says nothing of it: when it matters, write the JSON lines or the XML beside it.

  What a host "gave no answer to" follows the sweep that looked for it. The line `-v`
  prints for a host that is down, and the closing remark, list the neighbour table
  among the things the host gave no answer to only when that sweep read the table. A
  host whose sweep could not read it was judged by its answers alone, and the table is
  left out for that host and for no other: when some sweeps of a run read the table and
  some could not, the closing remark has a sentence for each group of hosts.

  A local network discovery ends by saying that the addresses that gave no answer are
  taken to hold no device. It says that only of an address whose sweep read the table.
  Of the others it says that they gave no answer while the table could not be read,
  and may hold a device that answers nothing RaadMap sends.
- **A network that keeps its devices apart hides them.** Many wireless networks for
  guests let a device talk to the router and to nothing else. Such a network shows the
  router and little more, to any tool.
- **One hardware address for many addresses is usually a router** answering on behalf
  of others, not many devices.
- **A hardware address can be made up.** Telephones and laptops now use a random one
  on each network. The report marks such an address as set locally and names no maker
  for it.
- **An answer to the all-nodes group can be made up too.** Nothing proves that an
  answer comes from the address it names, so one device on the link can answer as many
  devices that do not exist, each then listed as up and found by `multicast`. RaadMap
  bounds the damage and cannot prevent it: at most 4,096 answers to one request are
  taken, only addresses on an attached network are kept, and `--max-targets` bounds the
  run. A device that shows `multicast` alone, with no hardware address, has proved
  less than one the neighbour table confirms.
- **A maker is a lead, and a name is what the device says.** The maker is the
  organisation the address's block was assigned to, which is often the maker of a
  network chip and not of the device, and it is as new as your copy of the registry.
  A name comes from the device or from whoever runs the reverse zone of its address;
  nothing proves it. A device that answers none of the four questions has no name in
  the report, which is the ordinary case for a telephone.

## For developers

The work is in `internal/discover`. Nothing there builds a packet by hand or opens a
raw socket.

| File | What it does |
|---|---|
| `networks.go` | Which networks the machine is attached to, and which addresses a sweep covers |
| `sweep.go`, `pass.go` | A sweep: the passes, the batches, and the reading of the table after each |
| `echo.go`, `datagram.go` | The echo request and the empty datagram; for IPv6, the interface each answer arrived on, from the socket's control message |
| `multicast.go` | The IPv6 all-nodes request, which answers came in on the link that was asked, and which of the addresses it turns up are kept |
| `table.go` | A neighbour entry, the rule for when an entry is an answer, and how the readings of a run went (`TableReading`: the rows passed over, a sweep's failed reading and the IPv6 search's, each kept apart), which becomes the caveats of its report |
| `netlink.go`, `procarp.go`, `table_linux.go` | Linux's table: the netlink answer, `/proc/net/arp`, and the reading of both. The fallback to the text table takes its path as a parameter, so its test runs on every system |
| `table_bsd.go`, `table_darwin.go` | The table of macOS and the BSDs, and the dating of an entry on macOS |
| `finding.go` | What a sweep reports of each address, as an `output.Neighbour`, and whether that sweep could read the neighbour table (`Finding.TableUnread`), which decides what a message says the address gave no answer to |
| `clamp.go` | The bound on what a lookup may write into a report: 255 bytes a value, 64 names and 64 services a device |
| `scripted.go` | An Engine that sends nothing and reads a scripted neighbour table, for the tests of other packages. The script can fail chosen readings of the table, or be a build with no table reader at all |

`internal/scan/local.go` joins it to host discovery through the `LocalFinder`
interface, and `cmd/raadmap/local.go` makes the finder, refuses what a system cannot
do, and settles the targets. The command takes its finder from a function it is handed
(`finderMaker`), so its tests run on a scripted machine (`discover.NewScripted`) and
read what would have been sent from the scripted wire. `local_ipv6_test.go` takes a
command line through each step before the scan; `local_run_test.go` runs the whole
command, from the plan to the report in every format, and so checks that the command
calls those steps, with the scan's own rate limit, in the right order. A whole run on
the scripted machine is given one discovery pass and no reverse lookup, which is what
keeps the scan itself off the network: its one pass is the echo request or datagram of
the scripted finder, and never a connection.

Two function types let other packages add to a device without `discover` knowing them.
The command joins them in `cmd/raadmap/local.go`: the maker comes from
`internal/maker` (`maker.Lookup`) and the names from `internal/names`, through a
resolver made for the plan (`systemNames`), which leaves reverse DNS out under `-n` and
asks a device with a public address directly only when the operator named the targets.
What a lookup returns is untrusted text, a device's own choice of words: `discover`
cuts every value to 255 bytes and every list to 64 entries before any report writer
sees it (`clamp.go`), so the bound holds for every format.

| Type | What a function of it does | When it is called |
|---|---|---|
| `discover.VendorLookup` | Names the organisation a hardware address is assigned to and says whether the address was assigned or set locally. It must not use the network | Once for each hardware address found |
| `discover.NameLookup` | Asks a device what it calls itself and writes the names, maker, model, announced services and workgroup into the device's `output.Neighbour` | In a run that scans no port (`Request.Names`): once for each device that answered, sixteen at a time, each after its turn in the rate limit of the scan |

A third function there, `vendorNote` (`maker.Note`), says why no maker can be named
(the registry has not been downloaded, say). When it has something to say and the
report lists a hardware address a maker assigned, the report closes with a note that
carries it.

The command's tests start with no lookup of names, and a scripted finder is never
handed the lookup the command chose: a scripted machine's addresses are not this
machine's, and the real lookup would look for them on the network the tests run on. A
test that wants names sets a scripted lookup, or the real one for a run kept to the
loopback address. The engines guard themselves as well: in the tests, the lookup of
names, local network discovery, the scan, the target parser and the downloads of the
two update commands each stop the program before they use the real network for anything
but this machine's own addresses (`internal/realnet`). The tests of each package that can reach the network switch that
guard on before they run, and a test fails for a package that does not.

Tests: `go test ./internal/discover`. They read no neighbour table but this machine's
own and send to nothing but its loopback addresses. The parsers are tested against
answers recorded from real systems, kept in `internal/discover/testdata` with every
address replaced by one reserved for documentation; `fixtures_test.go` says how each
was recorded. The sweep itself is tested with senders and a table that exist only in
memory.

Three tests need the machine to report a closed UDP port on its loopback address, and
skip, with the reason, on a machine that does not: one whose firewall drops the report
or, for the command's own test of `-PR`, one that runs a discard service on port 9. `internal/discover/looptest` makes that check, with
code of its own so that a fault in the package cannot turn a failure into a skip.

The test of the all-nodes request through the system's own socket
(`TestGatherCollectsEveryAnswer`) asks on the loopback interface, which on Linux has no
link-local address. There it runs when `RAADMAP_TEST_ALL_NODES_INTERFACE` names an
interface that leads nowhere, and hears this machine's own answer. The test tells the
guard of the real network that the interface it was given leads nowhere
(`realnet.LeadsNowhere`); whoever sets the variable answers for that being true. It checks that the
answer is delivered and that the socket names the interface it arrived on;
`TestTheSocketSaysWhereAnAnswerWithNoZoneArrived` checks the same of an answer whose
address names no interface, with this machine's own loopback address:

```sh
ip link add dummy0 type dummy && ip link set dummy0 up    # as root, once
RAADMAP_TEST_ALL_NODES_INTERFACE=dummy0 go test -run 'TestGatherCollectsEveryAnswer|TestTheSocketSays' ./internal/discover
```

A container started with no network is a good place for this run: nothing but the
container's own loopback and dummy interfaces can then carry a packet.

The Linux table reader and echo socket are compiled for Linux alone, so run the whole
suite on Linux as well when you change them. The official Go image, in a container with
no network and the module cache mounted read-only, needs nothing fetched. That image has
no tool to make a dummy interface, so `TestGatherCollectsEveryAnswer` is skipped there,
as on any Linux machine without one.

## Sources

Everything here is written from public standards, the operating systems' own
documentation and our own observations ([CLEAN_ROOM.md](../CLEAN_ROOM.md)). No other
discovery tool's code, data or manual was used.

| Subject | Source |
|---|---|
| Address resolution for IPv4 | RFC 826 |
| Neighbour discovery for IPv6, the states of an entry and the times of a check | RFC 4861, sections 7.3 and 10 |
| Echo requests | RFC 792 (IPv4), RFC 4443 (IPv6) |
| The group of all IPv6 nodes | RFC 4291, section 2.7.1 |
| The interface a datagram arrived on, handed over by the socket | RFC 3542, section 6.2 |
| The discard service | RFC 863 |
| Private, link-local and unique local ranges | RFC 1918, RFC 3927, RFC 4193 |
| Network and broadcast addresses, blocks of two addresses | RFC 3021 |
| Universal and locally administered hardware addresses | IEEE 802 |
| Addresses used in examples and tests | RFC 5737, RFC 7042 |
| Linux: the neighbour table over netlink, its text form, its limits, unprivileged echo | rtnetlink(7), netlink(7), proc(5), arp(7), icmp(7) |
| macOS and the BSDs: the routing information base, the lifetime of an entry | route(4), arp(4), sysctl(3) |
| The unprivileged echo socket and the routing messages, in Go | `golang.org/x/net` (BSD-3-Clause; [THIRD_PARTY.md](../THIRD_PARTY.md)) |
