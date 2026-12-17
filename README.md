# RaadMap

RaadMap finds which TCP and UDP ports a host has open and identifies the service,
product and version behind each one. It then tells you, without sending anything about your targets
to anyone, which published vulnerabilities may apply to what it found. It also finds
every device on the network it is attached to, hardware address included, even a device
that filters every port. It is one program with its own fingerprint database, written
from scratch and released under the Apache License 2.0.

RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the
CortexTrace team. The name is from the Somali *raad*: a trace, a footprint.

**Released:** version 0.1.0, 17 December 2026. Downloads, signed checksums and
install steps are on the [release page](https://github.com/CortexTrace/raadmap/releases/tag/v0.1.0).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/release/html-report-dark.png">
  <img src="docs/images/release/html-report-light.png" width="860" alt="The top of a RaadMap HTML report from version 0.1.0. A header names the report and the time the scan started. A panel titled The scan lists the command, elapsed time, targets, ports tried, method and start and finish times. A Summary panel shows cards for 1 host up, 0 hosts down, 3 open ports, 2 services identified, 10 vulnerabilities matched and 3 known to be exploited, then the listed vulnerabilities by severity: 3 critical, 3 high, 2 medium and 0 low. A closing line says that a match is a lead to check and not a finding.">
</picture>

The HTML report of a scan of the documentation's laboratory. Its vulnerability records
are invented examples, numbered CVE-2099, and the report says so.

**Scan only systems you own or are authorised in writing to test.** Every example on
this page scans the machine it is run on, `127.0.0.1`, but for the local network
discovery, which looks at the networks the machine is attached to.

## What it does

- **Finds open ports** by ordinary TCP connections to single hosts, lists, ranges and
  CIDR blocks, IPv4 and IPv6. It first checks which hosts answer, tries silent ports
  again, and keeps a pace that starts gently and backs off when the network stops
  keeping up.
- **Scans UDP ports too** (`-sU`), with ordinary sockets and no special privileges. Each
  common UDP service is sent one request in its own protocol (a DNS question, an NTP
  client packet, an SNMP read of the system description), so an open port answers and
  is identified from its answer. UDP and TCP ports can be scanned in one run.
- **Maps what a filter lets through, when you ask.** With the right to send packets of
  its own making it also scans by ACK, by receive window and by FIN-ACK (`-sA`, `-sW`,
  `-sM`), scans SCTP ports (`-sY`) and the protocols a host speaks on top of IP
  (`-sO`), finds hosts that filter connections by ACK, UDP, SCTP and ICMP probes
  (`-PA`, `-PU`, `-PY`, `-PE`, `-PP`, `-PM`) and traces the route to each host
  (`--traceroute`), each with what its result can and cannot tell you.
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
  and the key exchange, post-quantum groups included, with the server's JARM
  fingerprint, and what a mail or file transfer server says it supports. The services of
  a Windows domain are named too: Kerberos, the password change service, the RPC endpoint
  mapper, the directory, file sharing with the computer, domain and Windows build its
  challenge states, Remote Desktop and WinRM.
- **Takes care with industrial controllers and printers.** On the ports they use, it
  waits for a greeting and asks only in that port's own protocol, read-only, because a
  controller may stop and a printer may print on a request written for another
  protocol. The report says what it held back and why; `--probe-fragile-ports` sends
  every probe for devices known to tolerate it
  ([docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md)).

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/release/industrial-dark.png">
    <img src="docs/images/release/industrial-light.png" width="706" alt="A terminal after the command raadmap -sV -n -p 22,502 127.0.0.1, run with RaadMap 0.1.0. Port 502/tcp is open and listed as mbap with a question mark, not identified: no fingerprint matched, the name is a guess from the port number, and the service sent nothing to quote. A yellow Note says that only this port's own protocol was asked, because industrial controllers and printers use it and may stop or print on a request written for another protocol, and that --probe-fragile-ports sends every probe.">
  </picture>
- **Flags a likely honeypot.** A host whose answers carry the defaults of known decoys,
  or that does what no real host does (every port open, one protocol on every port, an
  SSH release its own algorithms contradict), is reported as a likely honeypot with each
  reason and a confidence, never as a fact ([docs/HONEYPOTS.md](docs/HONEYPOTS.md)).
- **Names the application, and the server in front of it.** A Jenkins behind nginx is
  reported as Jenkins, with nginx kept beside it; both get their identifiers, and each
  that states its version is matched against the vulnerability index.
- **Matches vulnerabilities offline** against a local index you download once, and marks
  every match for what it is: a lead from a version number, never a finding.
- **Writes for people and for programs:** a readable report on the screen, in colour
  on a terminal, an HTML report to open in a browser and hand on, and XML, a form for
  line tools, or JSON lines in files.
- **Reads the command line you already type.** RaadMap's own long options, and beside
  them the spellings people use for a port scanner (`-p`, `-sV`, `-Pn`, `-T4`, `-oX`),
  each accepted only when RaadMap does what it asks for.
- **Is safe by default.** Every probe is a request an ordinary client sends. None signs
  in, none changes data, none is built to stress or crash a service. Options whose
  purpose is to hide a scan from a network's defenders are refused.

## Install

Nobody has to build RaadMap. Install it once and type `raadmap` in any terminal: bash,
zsh, fish or PowerShell. It is one self-contained program with the fingerprint database
compiled in, and it needs no special privileges to run; only the scans that build their
own packets (`-sS` and the others of
[docs/REFERENCE.md](docs/REFERENCE.md#scans-of-packets-raadmap-builds)), which you have
to ask for, do. The packages, Homebrew and the install script also give
you the short name `raad` for the same program, the manual page (`man raadmap`) and
completion of options with the Tab key. On Windows you get both names and the completion
script. The plain download at the end of this section says what its own steps install.

The first release will be 0.1.0. Until it is published the commands of this section
have nothing to download, and [building from source](#build-from-source) is the way to
get the program.

**macOS and Linux, with Homebrew:**

```sh
brew install cortextrace/tap/raadmap
```

**Debian and Ubuntu.** Download the `.deb` for your processor from the
[releases page](https://github.com/CortexTrace/raadmap/releases), then, in the folder it
was saved to (the `./` tells `apt` that this is a file and not the name of a package):

```sh
sudo apt install ./raadmap_0.1.0_linux_amd64.deb
```

**Fedora and its relatives.** Download the `.rpm` for your processor, then, in the
folder it was saved to:

```sh
sudo dnf install ./raadmap_0.1.0_linux_amd64.rpm
```

**Windows, with Scoop:**

```powershell
scoop bucket add cortextrace https://github.com/CortexTrace/scoop-bucket
scoop install raadmap
```

**Windows, without Scoop.** This installs for your user alone, asks for no administrator
rights and adds RaadMap to your PATH:

```powershell
irm https://raw.githubusercontent.com/CortexTrace/raadmap/main/install.ps1 | iex
```

**Linux, macOS and FreeBSD, in one line.** This installs into `/usr/local/bin`, asking
for your password with `sudo` when that folder needs it:

```sh
curl -fsSL https://raw.githubusercontent.com/CortexTrace/raadmap/main/install.sh | sh
```

To install for your user alone, into `~/.local/bin`, with no administrator rights:

```sh
curl -fsSL https://raw.githubusercontent.com/CortexTrace/raadmap/main/install.sh | sh -s -- --user
```

Both install scripts check the release's signature and the download's checksum before
they unpack anything, and stop without installing when either is wrong. Each prints how
to remove RaadMap again.

Then, in a new terminal on Linux, macOS or FreeBSD:

```sh
raadmap --version
raad --version
man raadmap
```

and in a new PowerShell or Command Prompt window on Windows, which has no manual pages
(`raadmap --help` prints the options, and [docs/REFERENCE.md](docs/REFERENCE.md)
describes each one):

```powershell
raadmap --version
raad --version
raadmap --help
```

**A plain download, checked by hand**, on Linux and macOS. Every release carries an
archive for each system, a file of SHA-256 checksums and a signature over that file made
with the RaadMap release key. The signature is checked with `ssh-keygen`, which is part
of OpenSSH and so of macOS and of nearly every Linux system. The commands below are for Linux on Intel and AMD; for
another system put its archive's name in their place, such as
`raadmap_0.1.0_darwin_arm64.tar.gz` for macOS on Apple silicon.

Download the archive, the checksums, their signature and the public half of the release
key, and check that the checksum file was signed by that key:

```sh
curl -fsSLO https://github.com/CortexTrace/raadmap/releases/download/v0.1.0/raadmap_0.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/CortexTrace/raadmap/releases/download/v0.1.0/SHA256SUMS
curl -fsSLO https://github.com/CortexTrace/raadmap/releases/download/v0.1.0/SHA256SUMS.sig
curl -fsSLO https://raw.githubusercontent.com/CortexTrace/raadmap/main/packaging/release-key/allowed_signers

ssh-keygen -Y verify -f allowed_signers -I releases@raadmap -n raadmap-release -s SHA256SUMS.sig < SHA256SUMS
```

Check that the archive is the one the checksum file lists. On Linux:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

On macOS, which has `shasum` in its place:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Go on only when the first check printed a line that begins with
`Good "raadmap-release" signature` and the second printed `OK` beside the archive's name.
Then unpack the archive and install the program and its manual page. The steps are the
same on Linux and macOS:

```sh
tar -xzf raadmap_0.1.0_linux_amd64.tar.gz
sudo install -d /usr/local/bin /usr/local/share/man/man1
sudo install -m 755 raadmap /usr/local/bin/raadmap
sudo install -m 644 man/raadmap.1 /usr/local/share/man/man1/raadmap.1
```

For the short name, first make sure nothing else on your system answers to it:
`command -v raad` must print nothing. Then:

```sh
sudo ln -s raadmap /usr/local/bin/raad
sudo ln -s raadmap.1 /usr/local/share/man/man1/raad.1
```

After these steps `raadmap --version`, `raad --version` and `man raadmap` all answer in
a new terminal. The steps install no completion for the Tab key: the scripts for bash,
zsh and fish are in the archive's `completions` folder, and
[docs/PACKAGING.md](docs/PACKAGING.md) says where each one goes. That page also gives the
check for Windows and for a system whose `ssh-keygen` is too old to check a signature,
says what each way of installing puts where, and explains how a release is built and
signed.

## Build from source

Contributors, and anyone who prefers to, can build RaadMap. It needs Go 1.26.4 or later
and nothing else. From a checkout of this repository:

```sh
go build ./cmd/raadmap
./raadmap --version
```

That gives the same self-contained program in the current folder. Run it as `./raadmap`,
or move it to a folder on your PATH to run it as `raadmap` like an installed copy.

## Quick start

```sh
# The 1000 most common ports of this machine, with every service identified
raadmap 127.0.0.1

# Chosen ports, on IPv4 and IPv6 loopback
raadmap -p 22,80,443,5432 127.0.0.1 ::1

# Every port, at a thousand connections a second, with progress every five seconds
raadmap -p- -T4 --stats-every 5s 127.0.0.1

# The 100 most common UDP ports
./raadmap -sU 127.0.0.1

# TCP and UDP ports in one run: U: marks UDP ports, T: marks TCP ports
./raadmap -sU -sT -p U:53,123,161,T:22,80,443 127.0.0.1

# Which addresses of a block are up; no port is scanned
raadmap -sn 127.0.0.0/30

# Every device on the networks this machine is attached to, with its hardware address
raadmap --local-network

# Download the registry that names the maker of a hardware address (once)
raadmap vendor update

# See what a scan would cover, without sending anything
raadmap -sL 127.0.0.0/30

# More detail in the report, and the reason for every state
raadmap -v --reason -p 22,80,443 127.0.0.1

# The report on the screen, and every format in files: scan.txt, scan.xml, scan.grep, scan.jsonl, scan.html
raadmap -p 22,80,443 -oA scan 127.0.0.1

# JSON lines to another program
raadmap -q -p 1-1024 -oJ - 127.0.0.1 | jq -r 'select(.port) | .port'
```

`raadmap -h` prints every option, grouped by topic.
**[docs/REFERENCE.md](docs/REFERENCE.md) is the full reference:** each option with what
it does, its default and an example, every accepted spelling, the exact values of the
timing templates, and what is refused and why.

## The report

With no output option RaadMap prints a readable report, and on a terminal it prints it
in colour: the state of each port, the name of each service, the labels, the
vulnerabilities by severity and the notes each have a colour of their own. This is a
scan of two stand-in services the test suite starts on this machine
(`internal/doclab`), and one port with nothing behind it: an SSH server that sends an
exchange recorded from OpenSSH 9.6p1 on Ubuntu 24.04, and a mail server that answers
as Postfix does. `-sV` asks for what RaadMap does anyway, the identification of every
service, and `-n` skips the reverse lookup of the address.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/scan-dark.png">
  <img src="docs/images/scan-light.png" width="706" alt="A terminal after the command raadmap -sV -n -p 20022,20125,20129 127.0.0.1. The report opens with a bold heading and the address 127.0.0.1 in cyan. Two ports are listed, 20022/tcp and 20125/tcp, each with the word open in green and the name of its service, ssh and smtp, in bold, followed by OpenSSH 9.6p1 on Ubuntu and Postfix. Under the SSH port, blue labels name the identifiers and each list of algorithms. The closing summary is bold, and a last line begins with a yellow Note and says that vulnerabilities were not matched because there is no local index.">
</picture>

A UDP scan (`-sU`), here with the closed ports listed too, has a state of its own, for
a port that gave no answer and so may be open or filtered:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/udp-dark.png">
  <img src="docs/images/udp-light.png" width="706" alt="A terminal after the command raadmap -sU -n --show-closed -p 20020-20029 127.0.0.1. Ten UDP ports are listed: eight with the word closed in red, port 20023 with open in green and, under it, the answer of a service that was not identified, and port 20027 with open|filtered in yellow. The closing summary, in bold, counts 1 open, 8 closed, 0 filtered and 1 open|filtered.">
</picture>

With a local index of vulnerabilities, each port lists the published ones that may
apply to what it runs. These are invented records for the stand-in SSH server:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/vulnerabilities-dark.png">
  <img src="docs/images/vulnerabilities-light.png" width="706" alt="The vulnerabilities section of a report in a terminal, from the command raadmap -n -p 20022 127.0.0.1. Under a blue heading that counts 6 matches, each entry gives an identifier and a severity in the colour of the severity: critical in bold magenta, high in red, medium in yellow and low in blue, then a score and a likelihood. Three entries carry the mark KNOWN EXPLOITED in white on red. Blue labels open the lines that state a condition and the groups Client-side and Ruled out. The section ends with the sentence that a version match is a lead to check, not a finding.">
</picture>

Every picture is a real run, drawn as a terminal shows it, and each is kept in a dark
and a light theme in [docs/images](docs/images); this page shows the one that matches
yours. `tools/screenshots/make.sh` makes them again. The colours are your terminal's
own, the words are the same without them, and a pipe or a file gets plain text:
`--color auto|always|never`, `NO_COLOR` and `TERM=dumb` decide otherwise
([docs/REFERENCE.md](docs/REFERENCE.md#output)), and a file named with `-oN` is never
coloured.

As text, the report of the first scan is this. A test runs the command again and fails
when the report below is not what it prints, the times a run measures aside:

<!-- run with no index: raadmap -n -p 20022,20125,20129 127.0.0.1 -->
```text
RaadMap 0.1.0-dev scan report
Started: 2026-12-17 09:28:16 UTC
Command: raadmap -n -p 20022,20125,20129 127.0.0.1

Scan report for 127.0.0.1
Host is up (0.186 ms median latency).
Not shown: 1 closed tcp port (refused)

PORT       STATE  SERVICE  VERSION
20022/tcp  open   ssh      OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)
    Identifiers:        cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*,
                        cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*
    SSH
      Identification:   protocol 2.0, software OpenSSH_9.6p1, comment
                        Ubuntu-3ubuntu13.20
      Distribution:     Ubuntu, package revision 3ubuntu13.20
      Key exchange:     sntrup761x25519-sha512@openssh.com, curve25519-sha256,
                        curve25519-sha256@libssh.org, ecdh-sha2-nistp256,
                        ecdh-sha2-nistp384, ecdh-sha2-nistp521,
                        diffie-hellman-group-exchange-sha256,
                        diffie-hellman-group16-sha512,
                        diffie-hellman-group18-sha512,
                        diffie-hellman-group14-sha256, ext-info-s,
                        kex-strict-s-v00@openssh.com
      Post-quantum:     sntrup761x25519-sha512@openssh.com
      Host keys:        rsa-sha2-512, rsa-sha2-256, ecdsa-sha2-nistp256,
                        ssh-ed25519
      Ciphers:          chacha20-poly1305@openssh.com, aes128-ctr, aes192-ctr,
                        aes256-ctr, aes128-gcm@openssh.com,
                        aes256-gcm@openssh.com
      MACs:             umac-64-etm@openssh.com, umac-128-etm@openssh.com,
                        hmac-sha2-256-etm@openssh.com,
                        hmac-sha2-512-etm@openssh.com,
                        hmac-sha1-etm@openssh.com, umac-64@openssh.com,
                        umac-128@openssh.com, hmac-sha2-256, hmac-sha2-512,
                        hmac-sha1
      Compression:      none, zlib@openssh.com
20125/tcp  open   smtp     Postfix (host name mail.lab.test; message size limit
                           10240000 bytes; VRFY offered)
    Identifiers:        cpe:2.3:a:postfix:postfix:*:*:*:*:*:*:*:*

Operating system: Ubuntu (as the host's services state it; not measured)
    Identifiers:        cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*

RaadMap done: 1 address scanned (1 up), 3 ports each: 2 open, 1 closed, 0
              filtered.
Services: 2 open ports listed; 2 identified, 1 of them with a version; 0 not
          identified.
Note: Vulnerabilities were not matched: no local index. Build one with "raadmap
       vuln update".
Finished: 2026-12-17 09:28:16 UTC
Elapsed: 315ms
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
| JSON lines | `-oJ FILE`, or `-oJ -` for standard output | A program will read it. This is RaadMap's own, complete format: one object that names the run, then one for each reported port, then one for each host |
| XML | `-oX FILE` | A tool that already reads scan results as XML will read it |
| Line form | `-oG FILE` | You want to search the result with `grep`, `awk` or `cut` |
| HTML report | `-oH FILE` | A person will read it in a browser, print it or hand it on: one file with nothing to fetch, showing every host, port, service and vulnerability ([an example](docs/examples/scan.html), [as a picture](docs/examples/scan.png)) |
| All five | `-oA BASE` | `BASE.txt`, `BASE.xml`, `BASE.grep`, `BASE.jsonl` and `BASE.html` |

All five are written from the same finished results, so a fact in one is in the others.
When results go to files the readable report is still shown on the screen; `-q` leaves
it out. `--reason` adds a column saying why each port is in its state, and `-v` prints
the report in full detail. Closed and filtered ports are counted for each host but
listed only with `--show-closed`, `--show-filtered` or `--show-all`.

A scan stopped with Ctrl-C writes what it has found, and `raadmap --resume FILE`
continues it from its JSON lines: the addresses already finished are kept and the rest
are scanned. `--append-output` adds a run to its files instead of replacing them, and
`--stylesheet` or `--webxml` lets a browser show the XML report as a page, through
RaadMap's own stylesheet ([docs/raadmap.xsl](docs/raadmap.xsl)).

[docs/OUTPUT.md](docs/OUTPUT.md) describes every format, line and field.

## Vulnerability matching, and your privacy

RaadMap can say which published vulnerabilities may apply to the products and versions
a scan found. It does this **on your own machine**, from a local index.

```sh
# Download the public data once (about seven and a half minutes), and again when you want it fresher
raadmap vuln update

# See how old the index is and what it covers
raadmap vuln status

# Ask about one product and version
raadmap vuln lookup OpenSSH 9.6p1

# Scan: every product found is matched against the index
raadmap -p 22,80,443 127.0.0.1
```

What this means for privacy:

- **Matching sends nothing.** The matching step of a scan, `vuln lookup` and
  `vuln status` read files on your machine and open no network connection. (The scan
  itself talks to the targets you named and, for their names, to your system's resolver,
  or to the DNS servers you name with `--dns-servers`; `-n` skips the reverse lookups.)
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

What the lists hold, in the readable report, the JSON lines, the XML and the HTML report
(the line form carries no vulnerabilities):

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
common. The default is the 1000 most common TCP ports and, for a UDP scan, the 100 most
common UDP ports. `U:` before an item makes it and the items after it UDP ports, and
`T:` makes them TCP ports: `-p U:53,161,T:22`; `S:` marks SCTP ports for `-sY`. The
sets are RaadMap's own, built from IANA registrations and the defaults products
document. With `-sO` alone, `-p` names protocol numbers instead (`-sO -p 1,6,17`).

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
more go unanswered than before. The wait for a TCP port adapts to each host, between
`--min-rtt-timeout` and `--timeout`. In our laboratory a scan of a host with 200 closed
ports, 200 a filter drops and one service took 8.1 seconds instead of 13.0 with the
fixed wait at the default `-T3`, and 2.5 seconds instead of 3.9 at `-T4`, with the same
state for every port in five runs of each. No port is settled on a shortened wait, so a
slow port is not called filtered early. A UDP port is waited for the whole `--timeout`
unless you give one of those two bounds.
[docs/PERFORMANCE.md](docs/PERFORMANCE.md) says what sets the speed of a scan and how to
tune it.

**What RaadMap refuses.** An option is accepted only when RaadMap does what it asks
for; anything else is refused with a message, never silently ignored.

- *Not implemented yet:* operating system detection by network stack (`-O`) and
  scripts (`-sC`, `--script`).
- *Out of scope:* every option whose purpose is to hide a scan from a network's
  defenders, such as decoys, forged source addresses and packet fragmentation.

## How a host is scanned

1. **Discovery.** RaadMap opens an ordinary TCP connection to ports 22, 80, 443 and 445
   of each target. A host that accepts or refuses any of them is up; a host that answers
   none is not scanned, and the run says so. Run with the right to send packets of its
   own making, RaadMap asks a target on no attached network with a SYN to each of those
   ports, an echo request, an ACK to port 80 and a timestamp request instead, and a
   host that answers any of them is up. A target on a network the machine is
   attached to is also looked up in the operating system's neighbour table and sent one
   echo request where the system allows it: a device that answered address resolution
   is up, and is scanned, whatever its ports do. `-Pn` skips this step, and
   `--local-network` is this step on its own, for every address of the local network
   ([docs/DISCOVERY.md](docs/DISCOVERY.md)). A run that scans no port (`--local-network`,
   `-sn`) then asks each device it found for its names, and every run names the maker
   of a hardware address from the local copy of the registry, when you have downloaded
   one ([docs/VENDORS.md](docs/VENDORS.md)).
2. **The scan.** Each TCP port of each host that is up gets one connection attempt: open
   (connected), closed (refused) or filtered (no answer in time, or reported unreachable
   by the network). A port that gave no answer is tried again, once by default. A UDP
   port (`-sU`) is sent one datagram instead; "UDP ports" below says what its four
   states mean.

   With `-sS` the TCP scan is half-open instead: RaadMap sends each port only the first
   segment of a connection, a SYN, and reads the answer. A SYN-ACK means open, a reset
   means closed, and no answer after the retries, or an ICMP unreachable report, means
   filtered. The connection is never completed: RaadMap answers a SYN-ACK with a reset
   of its own, so the port keeps nothing waiting. The pace, the retries and the host
   groups are the same, and discovery in step 1 sends a SYN to its four ports in place
   of a connection. It needs privileges, because the program builds the packets
   itself: root, or on Linux the capability `CAP_NET_RAW`. Asked for without them,
   RaadMap stops before it sends anything and says what is needed. It never scans by
   connection in its place. It is not offered on Windows. The ACK, window and FIN-ACK
   scans, the SCTP and IP protocol scans and the route trace need the same, and
   [docs/REFERENCE.md](docs/REFERENCE.md#scans-of-packets-raadmap-builds) says what
   each reports.
3. **Identification.** This step is always made by ordinary connection, whichever way
   a TCP port was found open. For each open port RaadMap waits for a greeting, tries the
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

`--packet-trace` shows the scan at work on standard error: for a half-open scan every
segment sent and every answer read, and for a scan by connection every connection
attempt and how it ended.

### UDP ports

`-sU` scans UDP ports, alone or beside the TCP scan (`-sU -sT`, or `-sU -sS` for a
half-open TCP scan). UDP has no handshake, so a UDP port is asked in another way:
RaadMap sends it one small request, in the protocol the port number suggests where it
knows one, and reads what comes back.

A UDP port ends in one of four states ([docs/OUTPUT.md](docs/OUTPUT.md), "UDP ports",
shows a scan with each of them in every output format):

| State | Reason | What happened |
|---|---|---|
| `open` | `udp-response` | The port answered the request |
| `closed` | `port-unreachable` | The host reported that nothing listens on the port |
| `filtered` | `unreachable` | A host or router reported that the port cannot be reached |
| `open\|filtered` | `no-answer` | Nothing came back. A service may be there and have nothing to say to the request, or a filter may have dropped it; silence is what both look like |

Three things are worth knowing before the first UDP scan:

- **It is slow, and that is the hosts' doing.** A host reports a closed UDP port with
  an error message, and hosts limit how many such messages they send: often one a
  second. RaadMap notices when a host is holding its error messages back, spaces its
  datagrams to that host out to match, and asks the silent ports again, so a closed
  port is not mistaken for a silent one. A hundred closed ports of such a host take
  about a minute and a half. [docs/PERFORMANCE.md](docs/PERFORMANCE.md) explains the
  pace and how to bound it.
- **`open|filtered` is an honest "cannot tell".** Most UDP services answer only a
  request in their own protocol. RaadMap sends such a request to the ports of the
  services it knows (DNS, NTP, SNMP, NetBIOS, SSDP, multicast DNS, memcached, IKE, TFTP,
  STUN, and Kerberos, LDAP and the password change service of a domain controller) and
  an empty datagram to every other port. When services are identified, a port that
  stays silent is also asked in the three protocols most often found away from their
  usual ports (SNMP, DNS and STUN), which finds an SNMP agent on a port of its own
  choosing. A service that answers none of these, or only clients it knows, stays
  silent and is reported `open|filtered`.
- **Nothing harmful is sent.** Every request is one an ordinary client of the protocol
  sends first: a question, never a change. A DHCP server is sent nothing but an empty
  datagram, because a DHCP request is a broadcast that would disturb the network.

`--port-budget` caps the time spent identifying one port (20 seconds by default), so a
port that accepts a connection and then says nothing cannot hold a scan up. When the
budget ends identification the report says so, so that an unknown service is never
mistaken for the service's own answer.

## The fingerprint database

The database is a folder of YAML files, one per service family, compiled into the
program. Each fingerprint names the probe it answers, the pattern it matches, what it
identifies, and **where the knowledge came from**: our own observation of a real service
with the exact image it was observed on, an RFC, the vendor's documentation, or a
permissively licensed fingerprint collection converted into RaadMap's format. Our own
entries are made with the collector (`tools/observe`), which starts a service in a
throwaway container bound to `127.0.0.1` and records how it answers, and they are tried
before converted ones. Nothing is taken from Nmap or from any software under a licence
that is not permissive ([CLEAN_ROOM.md](CLEAN_ROOM.md), [THIRD_PARTY.md](THIRD_PARTY.md)).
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
| Remote access and file | OpenSSH 10.0p2 (Debian 13), 9.7p1 (Alpine 3.20), 9.6p1 (Alpine 3.19 and Ubuntu 24.04), 9.2p1 (Debian 12); Dropbear 2024.85, 2022.83; vsftpd 3.0.5; SMB 2 and 3 on ports 445 and 139 (dialect and signing, and from the server's NTLM challenge Samba by name with its computer and domain names; observed on Samba 4.19.9 and 4.22.11); VNC (RFB version, observed on TigerVNC 1.13.1) |
| Services over UDP | CoreDNS 1.12.0; ISC BIND 9.20.32; dnsmasq 2.90; memcached 1.6.47; coturn 4.6.3 (STUN); MiniUPnPd 2.3.3 (SSDP); Net-SNMP 5.9.4 (product only, over SNMP versions 1, 2c and 3, on port 161 or any other); Samba 4.22 as an Active Directory domain controller (Kerberos, LDAP ping and root DSE, password change); and by protocol only, because the answer names no software: NTP (chrony 4.5, NTPsec 1.2.3), NetBIOS name service (Samba 4.19.9), multicast DNS (Avahi 0.8), IKEv2 (strongSwan 5.9.13), TFTP (tftp-hpa 5.2) |
| Industrial controllers and remote access | By protocol, observed so far only on honeypots that emulate them, not on a real device: Siemens S7 (module name and type, serial number and plant, on Conpot 0.6.0's emulation), EtherNet/IP (the identity a device lists, on the same) and PPTP (on Dionaea 0.11.0's emulation) |
| Generic protocols | HTTP, TLS, SSH, MQTT, AMQP 0-9-1, Bolt, LDAP, DNS, IMAP, POP3, SMTP, FTP, SMB2; over UDP: DNS, NTP, SNMP, NetBIOS name service, SSDP, multicast DNS, IKEv2, TFTP, STUN |

A service that is not in the table is still reported: its port, what it answered to each
probe, and the service its port number is registered for, marked as a guess.

## Documentation

| Page | What it covers |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | Every option, every accepted spelling, the timing templates, what is refused and why |
| [docs/OUTPUT.md](docs/OUTPUT.md) | The five output formats, line by line and field by field |
| [docs/DISCOVERY.md](docs/DISCOVERY.md) | Finding the devices on the local network: the methods, what each system allows, what is sent and where it falls short |
| [docs/VENDORS.md](docs/VENDORS.md) | Naming the maker of a device from its hardware address: the commands, the registry and why it is not built in |
| [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md) | Vulnerability matching: the commands, how it matches, what a match means, privacy and sources |
| [docs/DATABASE.md](docs/DATABASE.md) | The fingerprint database: schema, probes, what a record states, how to add a fingerprint |
| [docs/HONEYPOTS.md](docs/HONEYPOTS.md) | How a likely honeypot is recognised: the signs, their weights, and why a real host is not reported |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | What sets the speed of a scan, how to tune it, how the pace adapts and how to measure on your own machine |
| [docs/PACKAGING.md](docs/PACKAGING.md) | Installing and checking a release, what each package puts where, the manual page and completions, and how a release is built and signed |
| [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md) | Using RaadMap responsibly: permission, what it sends and never does, its safeguards on pace and range, and what data it keeps |
| [CLEAN_ROOM.md](CLEAN_ROOM.md) | RaadMap is written independently, and what it may draw on |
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
