# RaadMap output formats

RaadMap writes a finished scan in four formats. All four are built from the
same data, so a fact that appears in one appears in the others unless this
page says otherwise.

| Format | Name in code | Use it when |
|---|---|---|
| Text report | `text` (`output.FormatText`) | A person will read the result |
| JSON lines | `jsonl` (`output.FormatJSONLines`) | A program will read the result; this is RaadMap's own, complete format |
| XML document | `xml` (`output.FormatXML`) | A tool that already reads scan results as XML will read it |
| Line form | `grep` (`output.FormatGrep`) | You want to search or cut the result with `grep`, `awk` or `cut` |

The text report goes to standard output with no option. `-oN FILE`,
`-oJ FILE`, `-oX FILE` and `-oG FILE` write the text report, the JSON
lines, the XML and the line form to a file, `-oA BASE` writes all four,
and `-` as the file name sends a format to standard output in place of the
text report ([REFERENCE.md](REFERENCE.md), "Output"). This page describes
what each format contains.

Every example on this page is the output of a run of the command shown in
its report's heading. Nothing on the page is written by hand. The runs are
made in the laboratory the test suite sets up (`internal/doclab`).

The example of sections 2 to 5 is one run, which scans ten ports of this
machine, `127.0.0.1`, and writes all four formats. It finds:

- three **stand-in services** on the loopback address, which say what the
  real ones say: an SSH server that sends an exchange recorded from OpenSSH
  9.6p1 on Ubuntu 24.04 (port 20022); a web application behind a front
  server and inside TLS, answering as Jenkins 2.479.3 behind nginx 1.27.5
  does (port 20024); and a web application RaadMap's database has no
  entry for (port 20028). The other seven ports have nothing behind them;
- a **vulnerability index of invented records**, built from recorded
  answers in the sources' own layouts. Every identifier is in the made-up
  range `CVE-2099-...` and describes no real product. The limit for one
  port is set to four (`--vuln-limit 4`) so that the example shows what a
  list looks like when it is cut.

The example of section 6 is a local network discovery, in the same four
formats. No real network answers the same way twice, so that run is made on
a **scripted network**: the laboratory hands the command the networks this
machine is attached to, the operating system's neighbour table and what
each device answers, and the command does everything else as it does on a
real network. The addresses are reserved for documentation (RFC 5737), the
hardware addresses come from the block reserved for it (RFC 7042), and the
makers and names are invented.

A test (`TestDocumentedExamplesAreRuns` in `cmd/raadmap`) runs the commands
again and fails when this page shows anything else. Only the times a run
measures are left out of that comparison: when it started and finished,
how long it took, the latency, and the days the certificate has left. Those
are the figures of the run the page was last written from.

**Scan only systems you own or are authorised in writing to test.**

Contents:

1. [Text from a service is untrusted](#1-text-from-a-service-is-untrusted)
2. [The text report](#2-the-text-report)
3. [JSON lines](#3-json-lines)
4. [The XML document](#4-the-xml-document)
5. [The line form](#5-the-line-form)
6. [Devices on the local network](#6-devices-on-the-local-network)
7. [Where each fact appears](#7-where-each-fact-appears)
8. [For developers](#8-for-developers)

## 1. Text from a service is untrusted

A banner, a page title, a response header, a certificate name and a reverse
DNS name are all chosen by whoever runs the service. So is everything a
device on the local network says of itself: its names, its maker and model,
the services it announces, its workgroup. Such text may carry
terminal escape sequences (which can clear your screen, retitle your window
or worse), characters that reorder or hide text on screen, line breaks that
try to start a forged line of the report, or bytes that are not text at all.

RaadMap never passes such text through as it arrived. Every format lets
through printable characters only. Printable text in any script is kept as
it is, but for the backslash; everything else is replaced by a visible
escape:

| In the service's text | Written as |
|---|---|
| A backslash | `\\`, two backslashes |
| Line feed, carriage return, tab | `\n`, `\r`, `\t` |
| Any other ASCII control character (escape, NUL, delete and the rest) | `\xNN`, two hexadecimal digits |
| A byte that is not valid UTF-8 | `\xNN` |
| Any other character that does not print: the C1 control characters, characters that reorder or hide text, line and paragraph separators, unassigned and private-use characters, and every space other than the ordinary one | `\u{N}`, its code point in hexadecimal |

What this guarantees, format by format:

| Format | Guarantee |
|---|---|
| Text | Every value is sanitised before it is put in a line, and every line is checked as a whole before it is written. No control character or escape sequence reaches your terminal, and no field can begin a line of its own: when a long value wraps, its further lines are indented under the value, never at an indent where the report starts a heading, a port or a field. Long fields are cut to a stated length and end in `[...]` |
| XML | Every attribute and every piece of text is sanitised before it is encoded, so the document is always well formed and holds no character XML forbids |
| Line form | As the text report; in addition a slash is written `\|`, a comma `;` and a colon loses the space after it, so a service's text can never be read as another value, another port or another field |
| JSON lines | The JSON encoding escapes the ASCII control characters; RaadMap also escapes every other character that does not print as `\uXXXX`. A JSON reader gets back exactly the original text; only bytes that were not valid UTF-8 come back as the replacement character, because JSON cannot carry them |

A backslash is doubled because every escape begins with one. Each backslash
you see in a value is then the start of an escape RaadMap wrote, and the
value reads back to exactly what the service sent: `\x1b` is the escape
character, and a service that sends the four characters `\x1b` to look like
one is shown as `\\x1b`. A Windows path such as `C:\temp` is shown as
`C:\\temp`. The doubling is also what keeps a long value whole where it is
cut: the cut falls after a whole character or a whole escape, never inside
one, whatever follows a backslash. The JSON lines need no such rule, since
JSON has its own exact encoding (in which a backslash is also written
twice); read them when you want a value exactly as it was sent.

Two fields are quoted earlier, by the scanner, from the raw bytes of an
answer: `evidence` and `answers`. They keep printable ASCII, write a
backslash as `\\`, CR, LF and tab as `\r`, `\n`, `\t`, and every other
byte as `\xNN`. They hold at most the first 256 bytes of an answer and say
so with `truncated`. That is the same rule applied to bytes, so the text
report and the XML document show a quoted answer as it stands and do not
double its backslashes a second time.

A word of your own command line gets the same treatment when a message
repeats it: an option RaadMap does not know, a value it cannot read, a name
it cannot find. The scan, `raadmap vuln` and `raadmap vendor` all show such
a word as the table above writes it, with a backslash doubled and nothing
left out, between double quotes where it stands in a sentence. A word of
more than 256 characters is cut and ends in `[...]`.

## 2. The text report

<!-- run: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1 -->
```text
RaadMap 0.1.0-dev scan report
Started: 2026-12-16 23:39:56 AEDT
Command: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1

Scan report for 127.0.0.1
Host is up (0.108 ms median latency).
Not shown: 7 closed tcp ports (refused)

PORT       STATE  SERVICE   VERSION
20022/tcp  open   ssh       OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)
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
    Vulnerabilities (6 matched: 4 may apply to this service; 2 client-side or needing a module; 1
    ruled out, known to be exploited)
      CVE-2099-0101  critical  9.8  KNOWN EXPLOITED  likelihood 94.2%  version match, not confirmed
          Published 2099-01-02. Invented example: sshd runs code for a remote client before it signs
          in.
      CVE-2099-0102  high      8.1  KNOWN EXPLOITED  likelihood 61.0%  version match, not confirmed
          Condition: applies only on Alpine, which this scan did not establish.
          Published 2099-06-07. Invented example: sshd skips a check when it is built against one C
          library.
      CVE-2099-0104  medium    5.9  likelihood 1.2%  version match, not confirmed
          Published 2099-02-03. Invented example: sshd accepts a weakened handshake.
      Client-side: the published description of each names only client programs of the product and
      none of its server, so it concerns the people who run those programs, not this service.
      CVE-2099-0105  critical  9.9  likelihood 0.4%  version match, not confirmed  client-side
          Published 2099-04-05. Invented example: scp trusts a file name that the other side sends.
      and 2 more, 1 of them client-side or needing a module; none of them is known to be exploited.
      The JSON lines and XML reports list 4 of the 6; scan with "--vuln-limit 0" for every one.
      Ruled out: each entry below is known to be exploited, and its record is published under a
      condition that was ruled out. It is not counted among the matches. Its Condition line says
      what ruled it out, so that the ruling can be checked.
      CVE-2099-0103  high  7.5  KNOWN EXPLOITED  likelihood 87.0%
          Condition: applies only on Windows; ruled out because the service on this port states
          Ubuntu.
          Published 2099-07-08. Invented example: sshd follows a crafted path on one operating
          system.
      A version match is a lead to check, not a finding: a distribution may have fixed the fault
      without changing the version number.
20024/tcp  open   tls/http  Jenkins 2.479.3 (sign-in required)
    Front server:       nginx 1.27.5, in front of the application named above
    Identifiers:        cpe:2.3:a:jenkins:jenkins:2.479.3:*:*:*:*:*:*:*,
                        cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*,
                        cpe:2.3:a:f5:nginx_open_source:1.27.5:*:*:*:*:*:*:*
    HTTP
      Status:           403
      Server:           nginx/1.27.5
      Content type:     text/html;charset=utf-8
      Methods:          GET
      Headers:          Set-Cookie: JSESSIONID.408c3222 (HttpOnly)
                        X-Content-Type-Options: nosniff
    TLS
      Protocol:         TLS 1.3, cipher suite TLS_AES_128_GCM_SHA256, application protocol http/1.1
      Key exchange:     X25519MLKEM768 (post-quantum)
      Subject:          CN=web.lab.test
      Issuer:           CN=web.lab.test (self-signed)
      Names:            web.lab.test
      Key:              ECDSA, 256 bits
      Valid:            2026-01-01 to 2099-01-01 (expires in 26313 days)
    Vulnerabilities (4 matched: 3 may apply to this service; 1 client-side or needing a module; 1
    ruled out, known to be exploited)
      CVE-2099-0302  critical  9.1  KNOWN EXPLOITED  likelihood 45.0%
          product match, version not compared  for Jenkins
          Condition: the record names no release of the product, so the version was not compared.
          Published 2099-08-10. Invented example: the installer leaves a set-up account switched on.
      CVE-2099-0203  high      7.5  likelihood 3.1%  version match, not confirmed  for nginx
          Published 2099-03-05. Invented example: the server reads a request line that is too long.
      CVE-2099-0301  medium    6.5  likelihood 31.0%  version match, not confirmed  for Jenkins
          Published 2099-03-04. Invented example: the sign-in page discloses part of the
          configuration.
      Needs a module: the published description of each places the fault in an optional module,
      named on its line. It applies only where that module is loaded.
      CVE-2099-0201  high      8.2  likelihood 2.0%  version match, not confirmed
          needs ngx_http_mp4_module  for nginx
          Published 2099-05-06. Invented example: ngx_http_mp4_module reads past the end of a
          crafted file.
      Ruled out: each entry below is known to be exploited, and its record is published under a
      condition that was ruled out. It is not counted among the matches. Its Condition line says
      what ruled it out, so that the ruling can be checked.
      CVE-2099-0202  high  8.8  KNOWN EXPLOITED  likelihood 72.0%  needs ngx_http_dav_module
          for nginx
          Condition: applies only on Windows; ruled out because port 20022 of this address states
          Ubuntu.
          Published 2099-07-09. Invented example: ngx_http_dav_module follows a crafted path on one
          operating system.
      A version match is a lead to check, not a finding: a distribution may have fixed the fault
      without changing the version number.
20028/tcp  open   http      HTTP server
    HTTP
      Status:           200
      Title:            Lab shop
      Content type:     text/html
      Methods:          GET
    Not identified
      No specific fingerprint in RaadMap's database matched this service.
      Answers are quoted as received and are untrusted; \r, \n, \t and \xNN stand for bytes, and \\
      for a backslash.
        probe http-get:
          HTTP/1.1 200 OK\r\n
          Content-Type: text/html\r\n
          Content-Length: 172\r\n
          Connection: close\r\n
          \r\n
          <!doctype html>\n
          <html>\n
          <head>\n
          <title>Lab shop</title>\n
          </head>\n
          <body>\n
          <p>An item for sale in the lab shop.</p>\n
          <p>Another item for sale in the lab shop.</p>\n
          </body>\n
          </html>\n
        probes http-get-version, http-get-api-health, http-get-api-version, http-get-api-v1-version,
               http-get-vault-health, http-get-consul-version, http-get-v2:
          HTTP/1.1 404 Not Found\r\n
          Content-Type: text/plain\r\n
          Content-Length: 11\r\n
          Connection: close\r\n
          \r\n
          Not found.\n
        probe http-options:
          HTTP/1.1 405 Method Not Allowed\r\n
          Allow: GET\r\n
          Content-Length: 0\r\n
          Connection: close\r\n
          \r\n
      To describe it to RaadMap's database (docs/DATABASE.md), add an entry to db/<family>.yaml
      naming the probe, a pattern that matches its answer, the product and where the knowledge came
      from; or record a copy you run yourself with the collector, tools/observe.

Operating system: Ubuntu (as the host's services state it; not measured)
    Identifiers:        cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*

RaadMap done: 1 address scanned (1 up), 10 ports each: 3 open, 7 closed, 0 filtered.
Services: 3 open ports listed; 2 identified, 2 of them with a version; 1 not identified.
Vulnerabilities: 10 matched (7 may apply to the services found; 3 client-side or needing a module),
3 known to be exploited; 10 not confirmed by a test; 2 ruled out, known to be exploited.
Note: Listed all the same: 2 match(es) known to be exploited, each published under a condition the
       scan did not establish; the "Condition" line under each says which.
Note: The report leaves out 1 record(s): each is published for one edition or build of a product or
       only together with another product, which the scan did not establish, or names no release.
       None of them is known to be exploited: one that is would be listed with its condition.
Note: The scan ruled out 3 record(s): each is published only for an operating system of another
       family than the address's own services state; 2 of them known to be exploited, each listed
       under its port after "Ruled out:" with the condition and what ruled it out, and counted with
       no match.
Note: More than 4 vulnerabilities matched on 1 port(s), so 2 match(es) are not listed in the
       readable report, the JSON lines or the XML, 1 of them client-side or needing a module. Every
       match known to be exploited is listed, then the highest scores. Scan with --vuln-limit N for
       a longer list, or --vuln-limit 0 for every match.
Note: This product uses the NVD API but is not endorsed or certified by the NVD.
Note: Known-exploited status comes from the CISA Known Exploited Vulnerabilities catalogue (CC0
       1.0); its use does not imply endorsement by CISA or DHS.
Note: Exploitation likelihood is the EPSS score (https://www.first.org/epss), maintained by the
       EPSS Special Interest Group at FIRST with scores generated by Empirical Security.
Finished: 2026-12-16 23:40:00 AEDT
Elapsed: 4.107s
```
<!-- /run -->

### Reading it

**The heading** gives RaadMap's version, when the scan started and the
command line as it was given.

**Each address** begins with `Scan report for`, followed by the name you
gave and the address in brackets, or the address alone. Then:

| Line | Meaning |
|---|---|
| `Host is up (0.143 ms median latency).` | The address answered: a connection attempt, whether a port accepted it or refused it, or local network discovery (section 6). The latency is the median time an answer took, and is left out when nothing that can be timed answered |
| `Host did not answer: ...` | No port accepted or refused a connection, and the address answered no other way. The address may be down, or something may be dropping the connections. A second sentence says so when this system still held the device's hardware address from before the scan |
| `Reverse names:` | The names the address resolves back to. The examples were run with `-n`, which skips that lookup, so they have no such line |
| `Hardware address:`, `Found by:`, `Device names:`, `Device:`, `Services announced:`, `Workgroup:` | What local network discovery learned of the device at the address; section 6 explains each line |
| `Not shown: 7 closed tcp ports (refused)` | How many ports the table leaves out, by state, with the reason they are in that state. When every scanned port is in one state the line reads `All 100 scanned tcp ports are closed (refused).` |
| `Not tested: 40 tcp ports (...)` | Ports of the scan that were never tried on this address, because the scan skipped the address or stopped before it reached them. They are not closed and not filtered: nothing is known about them. The line is absent when every port was tried |
| `Operating system:` | The operating systems the address's services state, most often stated first. It is what the services say, not a measurement. The `Identifiers` line under it gives the product identifiers (CPE 2.3) for them |

**The table** has one row per listed port, lowest first:

| Column | Meaning |
|---|---|
| `PORT` | The port number and protocol, for example `20022/tcp` |
| `STATE` | `open` (the connection was accepted), `closed` (it was refused) or `filtered` (nothing answered in time, or the network reported the port unreachable) |
| `SERVICE` | The protocol RaadMap identified. `tls/http` is HTTP inside TLS; `tls` alone means only the TLS handshake succeeded. A name followed by a question mark, such as `upnp?`, is a guess from the port number and not an identification. `unknown` means nothing was identified and the number suggests nothing |
| `VERSION` | Product and version, then the distribution's build where the service states one (`Ubuntu 3ubuntu13.20`), then in brackets the short extra detail (`protocol 2.0`) and the operating system the service states, unless the build already names it. An SSH server's comment (`Ubuntu-3ubuntu13.20`) is not repeated in the brackets when the build read from it says all of it; a comment that holds more than the build is kept whole |

**The totals** close the report: the addresses scanned and how many
answered, the ports tried on each and their outcomes (with `not tested`
added when some ports were never tried); how many open ports were
identified, how many of those with a version, and how many were not
identified; how many vulnerabilities matched, how many are known to be
exploited and how many no test confirmed, then, apart from those, how many
records known to be exploited were ruled out; any closing notes; when the
scan finished and how long it took.

The count of vulnerabilities is of every match, listed or not. When some of
them carry a scope (see **Vulnerabilities** below) the line gives the
number matched and, in brackets, how many may apply to the services found
and how many are client-side or need a module. A record that was ruled out
is not a match: it is in none of those numbers, and when it is known to be
exploited the line ends with its own count. The example's ends `10 not
confirmed by a test; 2 ruled out, known to be exploited.`: one such record
under each of two ports.

A run that only looked for the hosts that answer reads `no port scanned` in
place of the outcomes.

**Closing notes** each begin `Note:` and are RaadMap's own remarks about
the scan as a whole, never a service's words. Each is a sentence on a line
of its own and begins with a capital letter. A note that wraps continues
under its text. A note can carry words RaadMap did not write (the reason
something failed, as the operating system gave it), so one that runs past
500 characters is cut there and ends in `[...]`. The note the run prints on
standard error is the same text, cut at the same character. There are two
kinds:

- A **caveat** says what can have left the results incomplete, and comes
  first. Today there are three, all about the operating system's neighbour
  table, which local network discovery reads (section 6): rows of it could
  not be read and were passed over, a sweep could not read it at all, or
  the search for IPv6 devices could not. Each way a device may have been
  missed, and the note says so. The example of section 6 closes with one.

  A caveat is part of the result, so the JSON lines and the XML document
  carry it too, as an entry of the run (sections 3 and 4): someone who is
  handed only a file still learns of it. The line form does not carry it
  (section 5).
- The other notes explain the results, and are in the text report alone.
  The other formats do not carry them, but every count such a note gives is
  in them: the example's `Note: The report leaves out 1 record(s)` and
  `Note: The scan ruled out 3 record(s)`, with its
  `services state; 2 of them known to be exploited`, are `conditional`,
  `ruled_out_total` and `ruled_out_known_exploited` on each port in the
  JSON lines and the XML, and the XML gives their sums over the scan as
  well ([section 7](#7-where-each-fact-appears)). The command line uses
  these notes for vulnerability matching. With no index there is one, which
  says that vulnerabilities were not matched and how to build an index.
  With an index, a note is written for each of these that applies
  ([VULNERABILITIES.md](VULNERABILITIES.md)):

  - the index is more than seven days old;
  - products were found that the index was not built for;
  - matches known to be exploited are listed under a condition the scan did
    not establish;
  - records were left out because of such a condition, none of them known
    to be exploited;
  - records were ruled out by the operating system the address's services
    state, with how many of them are known to be exploited and the
    statement that each of those is listed under its port after
    `Ruled out:`;
  - the limit for one port left matches out, with the option that changes
    the limit (`--vuln-limit`);
  - the notices the sources of the data ask for.

**Addresses that did not answer.** An address that did not answer and has
no port to list has nothing to show but its heading. Up to ten such
addresses are listed one by one. When a scan has more, as a scan of a wide
range usually does, none of them gets a heading and the totals begin with
`Not listed: 240 addresses that did not answer`, so the addresses that did
answer are not buried. The JSON lines, the XML and the line form always
list every address.

### Under each port

The lines indented under a row say what the service states about itself
beyond product and version. A line is printed only when RaadMap has the
fact. Values line up in one column and long values wrap under themselves.

| Line | Meaning |
|---|---|
| `Front server` | The server that answered first, for example a reverse proxy, with its version when it stated one, when RaadMap then identified the application behind it. The `VERSION` column names the application |
| `Identifiers` | Product identifiers (CPE 2.3) for looking up what the port names in other tools: the product and version first, then the front server, then the operating system the service states |
| `SSH` | What an SSH server states before any sign-in |
| `Identification` | The protocol version, software version and comment from the server's identification string |
| `Distribution` | The distribution whose build this is and its package revision, when the comment names them |
| `Key exchange`, `Host keys`, `Ciphers`, `MACs`, `Compression` | The algorithms the server offers, in its order of preference |
| `Post-quantum` | The key exchange methods on offer that use a post-quantum algorithm, or `none offered` |
| `HTTP` | What a web server's answers state |
| `Status`, `Title` | The status code of the answer to `GET /` and the page's title |
| `Server`, `Powered by`, `Content type` | The response headers `Server`, `X-Powered-By` and `Content-Type`, as sent |
| `Generator` | The page's generator meta element |
| `Redirects to` | Where a redirect answer points |
| `Methods` | The request methods the server says it allows |
| `Headers` | Further response headers worth reporting, such as the security headers present, one to a line in name order |
| `TLS` | The TLS session and the server's certificate |
| `Protocol` | The negotiated protocol version, cipher suite and application protocol |
| `Key exchange` (under `TLS`) | The negotiated group and whether it is post-quantum |
| `Subject`, `Issuer`, `Names` | The certificate's subject, its issuer (marked `self-signed` when it signed itself) and its alternative names |
| `Key` | The certificate key's type and size |
| `Valid` | The validity period, with the days left at the time of the scan, or `EXPIRED` |
| `Vulnerabilities` | Published vulnerabilities that may apply; see below |
| `Condition` | Under an entry of `Vulnerabilities`: a condition the entry's record is published under that the scan neither established nor ruled out. Only an entry known to be exploited carries one. Under an entry after `Ruled out`: the condition, then `ruled out because` and what ruled it out |
| `Ruled out` | Under `Vulnerabilities`, directly under the list of matches and before the line about version matches that closes the section: the entries below this line are records known to be exploited whose condition the scan ruled out. None of them is a match; each says what ruled it out |
| `Needs a module` | Under `Vulnerabilities`: the entries below this line are placed, by their own published description, in an optional module of the product. Each line names the module after `needs` |
| `Client-side` | Under `Vulnerabilities`: the entries below this line name, in their own published description, only client programs of the product and none of its server. Each line ends with `client-side` |
| `and N more ...` | Under `Vulnerabilities`: the list does not show every match. The line says how many are not shown, how many of those are client-side or need a module, that none of them is known to be exploited, and where the rest can be read |
| `Other scope` | Under `Vulnerabilities`: the entries below this line carry a scope this version of RaadMap does not explain; each line names it after `scope` |
| `Not identified` | The block for a service nothing specific matched; see below |
| `Note:` | Under a port, a note that says identification stopped: the time allowed for one port ran out, so a missing service or version may be the limit's doing and not the service's. The example has no such note |
| `Reason` | Why the port is in its state: `connected`, `refused`, `no-answer` or `unreachable`. The standard report prints it only where it says more than the state does, which is a filtered port the network reported `unreachable`; the full report prints it for every port. When the table has a `REASON` column (see the options below) the line is left out |
| `Fingerprint` | The database entry that matched (full detail only) |
| `Evidence` | The answer the identification came from, quoted (full detail only) |

**Vulnerabilities.** The heading counts every match for the port, whether
the list below it shows it or not. When every match may apply to the
service itself, the brackets hold that one number, followed by the words
may apply; otherwise they hold the number matched and how it divides, as
both headings of the example do. The list is in one order, the same in the
readable report, the JSON lines, the XML and `raadmap vuln lookup`:

1. every match **known to be exploited**, whatever else is true of it;
2. the matches that may apply to the service itself;
3. the matches whose own description places the fault elsewhere (a
   **scope**, below): those that need a module, then the client-side ones.

Within each, the highest score comes first, then the highest likelihood,
then the most recently published. Each line gives the public identifier,
the published severity and base score, `KNOWN EXPLOITED` when the
vulnerability is in the public catalogue of vulnerabilities known to be
exploited, the published likelihood of exploitation in the next 30 days,
and how far the match can be trusted:

| Words | Meaning |
|---|---|
| `version match, not confirmed` | Matched from the product and version alone. A distribution may have fixed the fault without changing the version number, so this is a lead to check and never a finding |
| `product match, version not compared` | Matched from the product alone: the record names the product and no release of it, so there was no version to compare the service's with. Only a record known to be exploited is listed on so little, and its `Condition` line says the same in full. It is a weaker lead than a version match: check whether the fault is in the release you run |
| `confirmed by a test` | A test of the service confirmed it. The format has the words so that a program which fills a report from its own tests can say so; a scan by this version of RaadMap makes no such test and never prints them |
| `not confirmed`, alone or after another kind of match | Matched some other way, which the words before it name, and still not confirmed by a test |

The publication date and the first sentence of the published description
follow each line. A line too long for the report's width keeps the columns
that fit and continues on the next line with the rest, still set two
spaces apart.

An entry known to be exploited can carry one more line, before its
publication date: `Condition: applies only on Alpine, which this scan did
not establish.` Its record is published under a
condition (for one edition or build, only together with another product
such as one operating system, or with no release named) that the scan
neither established nor ruled out. When the condition is that no release
is named, the line reads `Condition: the record names no release of the
product, so the version was not compared.` and the entry is a product
match, as on port 20024 of the example. A record of that kind that is not
known to be exploited is left out and counted in a closing note; one that is
known to be exploited is always listed, with its condition, so that it is
never missed. [VULNERABILITIES.md](VULNERABILITIES.md#records-published-under-a-condition)
says when a condition counts as established or ruled out.

**Records ruled out.** A record known to be exploited is never absent from
the report, even when the scan ruled its condition out. Such a record is
published for one operating system only, and a service of the address
states a system of another family. It is not a match, so it is not in the
list above and not in the heading's count of matches. It is listed
directly under the matches (and under the line that says what a shortened
list left out), below the line that begins `Ruled out:`. The sentence
about version matches, `A version match is a lead to check, not a
finding`, closes the section after both lists, so nothing stands between a
port's matches and the records ruled out for it. The heading ends
with its own count: `Vulnerabilities (4 matched: 3 may apply to this
service; 1 client-side or needing a module; 1 ruled out, known to be
exploited)`. Each entry gives the identifier, severity, score, `KNOWN
EXPLOITED` and likelihood, with no words about a match, then its condition
and what ruled it out: `Condition: applies only on Windows; ruled out
because port 20022 of this address states Ubuntu.` The port is named when
another port of the address stated the system; `the service on this port
states Ubuntu` is written when the port's own service did, as under port
20022 of the example. One address can
stand in front of more than one machine, so read the ruling before you
trust it. No limit shortens this list. A record that was ruled out and is
not known to be exploited is not listed; a closing note counts those, and
so does `ruled_out_total` in the JSON lines and the XML. A
port nothing matched still gets the heading and the list when a record
known to be exploited was ruled out for it.

A line ends with `for` and a product (`for nginx`) when the port names more
than one product, which it does when a front server answered before the
application behind it: the front server's version is matched as well, and
each entry says which of the two it is for.

Some entries carry a **scope**: their own published description places the
fault somewhere other than the service that answered on the port.
[VULNERABILITIES.md](VULNERABILITIES.md#scope) explains how the scope is
read. Each such line says so in its own words (`needs ngx_http_mp4_module`,
`client-side`), and unless the entry is known to be exploited it is listed
after the others, each kind under a line that says what it means:

- `Needs a module:` the description names an optional module of the product
  and no core part. The entry applies only where that module is loaded, and
  its line names the module.
- `Client-side:` the description names only client programs of the product
  and none of its server. The port is the server, so the entry concerns the
  people who run those programs on the machine.

When any entry carries a scope the heading gives the number matched and
counts the two groups apart, before the count of records ruled out that
the paragraph above describes: `Vulnerabilities (6 matched: 4 may apply to
this service; 2 client-side or needing a module; 1 ruled out, known to be
exploited)`.

**What a list leaves out, and what it never does.** Two limits shorten a
long list:

- The scan keeps at most 50 matches for one port, in the readable report,
  the JSON lines and the XML. `--vuln-limit N` sets another limit and
  `--vuln-limit 0` keeps every match.
- The standard readable report shows ten of the matches the scan kept. The
  full report (`-v`) shows them all.

Both limits keep the same way. **Neither removes a match known to be
exploited:** all of those are kept and shown, even when there are more of
them than the limit. The rest of the room goes to the highest scores,
whatever the scope, so a scoped match scored 9.8 is never left out while an
unscoped one scored 5.9 is kept; of two matches with the same score the one
with no scope is kept. What is kept is then listed in the order above.

A match that is not known to be exploited can be left out, and the report
says so each time:

- the heading counts every match;
- the line under a shortened list says how many are not shown, how many of
  those are client-side or need a module, that none of them is known to be
  exploited, and where to read them: `and 2 more, 1 of them client-side or
  needing a module; none of them is known to be exploited. The JSON lines
  and XML reports list 4 of the 6; scan with "--vuln-limit 0" for every
  one.`;
- a closing `Note:` gives the total the limit for one port left out of the
  readable report, the JSON lines and the XML, and names the option.

The JSON lines and the XML carry `vulnerabilities_matched` on the port for
the same purpose: more matched than there are entries means the list was
cut.

**A service that was not identified.** When nothing specific in the
database matched, the report says so under `Not identified` and quotes what
the service answered to each probe, a line of the answer to a row, as port
20028 shows in the example above. Probes that drew the same answer are
named together, on a line that begins `probes`, and the answer is quoted
once. To have the next scan name the service,
describe it to the fingerprint database: [DATABASE.md](DATABASE.md) explains
the entry (the probe named in the block, a pattern that matches the quoted
answer, the product, and where the knowledge came from) and the collector
that records a service you run yourself. When the port number is registered
for a service the block says so and marks it as a guess.

### Levels of detail

| Level | In code | What is printed |
|---|---|---|
| Standard (the default) | `output.DetailStandard` | Everything described above. A list is cut at 40 items and the vulnerabilities under one port at ten (and every further one known to be exploited), each cut saying how many more there are |
| Brief | `output.DetailBrief` | The heading, each address's lines and table, and the totals. Nothing under a port |
| Full | `output.DetailFull` | Everything in the standard report with no list cut short and every address listed, plus `Reason` for every port, `Fingerprint` and `Evidence` |

On the command line the standard report is the default, `-v` (and `-vv`,
`-vvv`, `-d`) asks for the full report and `--reason` (and `-A`) for the
reasons below. The command line keeps the limit on addresses that did not
answer at ten at every level, so a verbose scan of a wide range stays
readable; the brief level has no option of its own.

Three further options are independent of the level:

| Option | In code | Effect |
|---|---|---|
| Reasons | `TextOptions.Reasons` | Adds a `REASON` column after `STATE`, saying why each port is in its state, and says what shows that an address is up: `Host is up: a port accepted a connection` or `a port refused a connection` or, when no port of the scan answered and local network discovery found the device, `it answered address resolution`, `it answered an echo request`, `it answered a datagram` or `it answered a multicast query` |
| Addresses that did not answer | `TextOptions.MaxSilentHosts` | How many such addresses are still listed one by one: ten by default, every one in the full report or with a negative number |
| Width | `TextOptions.Width` | The column long values wrap at, 100 by default |

With `--reason` the table of the example begins:

<!-- run from "PORT ", to "20022/tcp": raadmap -n -p 20020-20029 --vuln-limit 4 --reason 127.0.0.1 -->
```text
PORT       STATE  REASON     SERVICE   VERSION
20022/tcp  open   connected  ssh       OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)
```
<!-- /run -->

A table row is never broken.

## 3. JSON lines

One JSON object per line: first every port, then every host, then every
caveat of the run. A port's line has no `record` key; a host's line begins
with `"record":"host"` and a caveat's with `"record":"caveat"`. Most runs
have no caveat, and their last line is a host's. The file is UTF-8, and
each line stands alone, so the result can be read as it is written and cut
with line tools. A reader should pass over a line whose `record` it does
not know: a later version may add a kind of line. There is no line for the
scan's totals: a figure the text report gives for the scan, such as the
number of records left out or ruled out in its closing notes, is the sum of
that figure over the port lines.

<!-- run file scan.jsonl: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1 -->
```json
{"host":"127.0.0.1","ip":"127.0.0.1","port":20022,"protocol":"tcp","state":"open","service":"ssh","product":"OpenSSH","version":"9.6p1","os":"Ubuntu","fingerprint_id":"openssh-ubuntu-banner","evidence":{"label":"service response (untrusted, quoted as received)","probe":"greeting","data":"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\\r\\n","truncated":false},"reason":"connected","info":"Ubuntu-3ubuntu13.20; protocol 2.0","ssh":{"protocol":"2.0","software":"OpenSSH_9.6p1","comment":"Ubuntu-3ubuntu13.20","distribution":"Ubuntu","package_revision":"3ubuntu13.20","key_exchange":["sntrup761x25519-sha512@openssh.com","curve25519-sha256","curve25519-sha256@libssh.org","ecdh-sha2-nistp256","ecdh-sha2-nistp384","ecdh-sha2-nistp521","diffie-hellman-group-exchange-sha256","diffie-hellman-group16-sha512","diffie-hellman-group18-sha512","diffie-hellman-group14-sha256","ext-info-s","kex-strict-s-v00@openssh.com"],"host_keys":["rsa-sha2-512","rsa-sha2-256","ecdsa-sha2-nistp256","ssh-ed25519"],"ciphers":["chacha20-poly1305@openssh.com","aes128-ctr","aes192-ctr","aes256-ctr","aes128-gcm@openssh.com","aes256-gcm@openssh.com"],"macs":["umac-64-etm@openssh.com","umac-128-etm@openssh.com","hmac-sha2-256-etm@openssh.com","hmac-sha2-512-etm@openssh.com","hmac-sha1-etm@openssh.com","umac-64@openssh.com","umac-128@openssh.com","hmac-sha2-256","hmac-sha2-512","hmac-sha1"],"compression":["none","zlib@openssh.com"]},"cpe":["cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*","cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"],"vulnerabilities":[{"id":"CVE-2099-0101","severity":"critical","score":9.8,"known_exploited":true,"likelihood":0.942,"match":"version","confirmed":false,"published":"2099-01-02","summary":"Invented example: sshd runs code for a remote client before it signs in."},{"id":"CVE-2099-0102","severity":"high","score":8.1,"known_exploited":true,"likelihood":0.61,"match":"version","confirmed":false,"published":"2099-06-07","summary":"Invented example: sshd skips a check when it is built against one C library.","condition":"applies only on Alpine, which this scan did not establish"},{"id":"CVE-2099-0104","severity":"medium","score":5.9,"likelihood":0.0123,"match":"version","confirmed":false,"published":"2099-02-03","summary":"Invented example: sshd accepts a weakened handshake."},{"id":"CVE-2099-0105","severity":"critical","score":9.9,"likelihood":0.004,"match":"version","confirmed":false,"published":"2099-04-05","summary":"Invented example: scp trusts a file name that the other side sends.","scope":"client"}],"vulnerabilities_matched":6,"vulnerabilities_scoped":2,"ruled_out":[{"id":"CVE-2099-0103","severity":"high","score":7.5,"known_exploited":true,"likelihood":0.87,"published":"2099-07-08","summary":"Invented example: sshd follows a crafted path on one operating system.","condition":"applies only on Windows","ruled_out_by":"the service on this port states Ubuntu"}],"ruled_out_total":2,"ruled_out_known_exploited":1}
{"host":"127.0.0.1","ip":"127.0.0.1","port":20024,"protocol":"tcp","state":"open","service":"http","product":"Jenkins","version":"2.479.3","tls":{"version":"TLS 1.3","cipher_suite":"TLS_AES_128_GCM_SHA256","key_exchange":"X25519MLKEM768","alpn":"http/1.1","certificate":{"subject":"CN=web.lab.test","issuer":"CN=web.lab.test","dns_names":["web.lab.test"],"key_type":"ECDSA","key_bits":256,"not_before":"2026-01-01T00:00:00Z","not_after":"2099-01-01T00:00:00Z","expired":false,"self_signed":true}},"fingerprint_id":"jenkins-version-header","via":{"product":"nginx","version":"1.27.5","fingerprint_id":"nginx-server-header"},"evidence":{"label":"service response (untrusted, quoted as received)","probe":"http-get","over_tls":true,"data":"HTTP/1.1 403 Forbidden\\r\\nServer: nginx/1.27.5\\r\\nX-Content-Type-Options: nosniff\\r\\nSet-Cookie: JSESSIONID.408c3222=node0labexamplesession0000000000.node0; Path=/; HttpOnly\\r\\nExpires: Thu, 01 Jan 1970 00:00:00 GMT\\r\\nContent-Type: text/html;charset=utf-8\\r\\nX-Hudson","truncated":true},"reason":"connected","info":"sign-in required","http":{"status":403,"server":"nginx/1.27.5","content_type":"text/html;charset=utf-8","methods":["GET"],"headers":{"Set-Cookie":"JSESSIONID.408c3222 (HttpOnly)","X-Content-Type-Options":"nosniff"}},"cpe":["cpe:2.3:a:jenkins:jenkins:2.479.3:*:*:*:*:*:*:*","cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*","cpe:2.3:a:f5:nginx_open_source:1.27.5:*:*:*:*:*:*:*"],"vulnerabilities":[{"id":"CVE-2099-0302","severity":"critical","score":9.1,"known_exploited":true,"likelihood":0.45,"match":"product","confirmed":false,"published":"2099-08-10","summary":"Invented example: the installer leaves a set-up account switched on.","product":"Jenkins","condition":"the record names no release of the product, so the version was not compared"},{"id":"CVE-2099-0203","severity":"high","score":7.5,"likelihood":0.031,"match":"version","confirmed":false,"published":"2099-03-05","summary":"Invented example: the server reads a request line that is too long.","product":"nginx"},{"id":"CVE-2099-0301","severity":"medium","score":6.5,"likelihood":0.31,"match":"version","confirmed":false,"published":"2099-03-04","summary":"Invented example: the sign-in page discloses part of the configuration.","product":"Jenkins"},{"id":"CVE-2099-0201","severity":"high","score":8.2,"likelihood":0.02,"match":"version","confirmed":false,"published":"2099-05-06","summary":"Invented example: ngx_http_mp4_module reads past the end of a crafted file.","product":"nginx","scope":"module:ngx_http_mp4_module"}],"vulnerabilities_matched":4,"vulnerabilities_scoped":1,"conditional":1,"ruled_out":[{"id":"CVE-2099-0202","severity":"high","score":8.8,"known_exploited":true,"likelihood":0.72,"published":"2099-07-09","summary":"Invented example: ngx_http_dav_module follows a crafted path on one operating system.","product":"nginx","scope":"module:ngx_http_dav_module","condition":"applies only on Windows","ruled_out_by":"port 20022 of this address states Ubuntu"}],"ruled_out_total":1,"ruled_out_known_exploited":1}
{"host":"127.0.0.1","ip":"127.0.0.1","port":20028,"protocol":"tcp","state":"open","service":"http","product":"HTTP server","fingerprint_id":"http-generic","evidence":{"label":"service response (untrusted, quoted as received)","probe":"http-get","data":"HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nContent-Length: 172\\r\\nConnection: close\\r\\n\\r\\n<!doctype html>\\n<html>\\n<head>\\n<title>Lab shop</title>\\n</head>\\n<body>\\n<p>An item for sale in the lab shop.</p>\\n<p>Another item for sale in the lab shop.</p>\\n</body>\\n</html>\\n","truncated":false},"reason":"connected","http":{"status":200,"title":"Lab shop","content_type":"text/html","methods":["GET"]},"answers":[{"label":"service response (untrusted, quoted as received)","probe":"http-get","data":"HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nContent-Length: 172\\r\\nConnection: close\\r\\n\\r\\n<!doctype html>\\n<html>\\n<head>\\n<title>Lab shop</title>\\n</head>\\n<body>\\n<p>An item for sale in the lab shop.</p>\\n<p>Another item for sale in the lab shop.</p>\\n</body>\\n</html>\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-version","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-api-health","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-api-version","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-api-v1-version","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-vault-health","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-consul-version","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-get-v2","data":"HTTP/1.1 404 Not Found\\r\\nContent-Type: text/plain\\r\\nContent-Length: 11\\r\\nConnection: close\\r\\n\\r\\nNot found.\\n","truncated":false},{"label":"service response (untrusted, quoted as received)","probe":"http-options","data":"HTTP/1.1 405 Method Not Allowed\\r\\nAllow: GET\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n","truncated":false}]}
{"record":"host","ip":"127.0.0.1","up":true,"latency_ms":0.108,"open":3,"closed":7,"filtered":0,"os":["Ubuntu"],"os_cpe":["cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"]}
```
<!-- /run -->

### A port's line

| Key | Meaning |
|---|---|
| `host` | The name you gave, or the address |
| `ip` | The address scanned |
| `port`, `protocol` | The port number and `tcp` |
| `state` | `open`, `closed` or `filtered` |
| `reason` | Why the port is in its state: `connected` (accepted), `refused`, `no-answer` (nothing before the timeout) or `unreachable` (the network reported it so) |
| `service` | The protocol identified, `tls` when only the TLS handshake succeeded, or `unknown` |
| `service_guess` | The service registered for the port number, given only when `service` is `unknown`. A guess, never an identification |
| `product`, `version` | From the matching fingerprint, when known |
| `os` | The operating system the service states |
| `info` | A short extra detail for the version column, for example `protocol 2.0`; parts are separated by `; `. For SSH it begins with the server's comment when there is one (`Ubuntu-3ubuntu13.20; protocol 2.0`) |
| `fingerprint_id` | The database entry that matched |
| `via` | The front server: its `product`, its `version` when it stated one, and the `fingerprint_id` that identified it. Present when a front server answered first and RaadMap then identified the application behind it, which the port's own `product` and `version` name |
| `stopped_on_budget` | `true` when identification stopped because the time allowed for one port ran out; absent otherwise |
| `tls` | The TLS session; see below |
| `ssh` | What an SSH server states; see below |
| `http` | What a web server's answers state; see below |
| `cpe` | Product identifiers (CPE 2.3) of everything the port names, in this order: `product` and `version`, the front server in `via`, and the operating system in `os` |
| `vulnerabilities` | Published vulnerabilities that may apply, in reporting order; see below. At most 50, or the number given with `--vuln-limit` (0 for no limit), and every further one known to be exploited |
| `vulnerabilities_matched` | How many published vulnerabilities matched the port's products in all. When it is more than the number of entries in `vulnerabilities`, the limit for one port left the rest out; none of those is known to be exploited. Absent when nothing matched |
| `vulnerabilities_scoped` | How many of `vulnerabilities_matched` carry a `scope`, listed or not. Absent when none does |
| `conditional` | How many published vulnerabilities were left out for this port because their record is published under a condition the scan neither established nor ruled out (for one edition or build, only together with another product such as one operating system, or with no release named). None of them is a match, none is listed and none is known to be exploited: one that is known to be exploited is in `vulnerabilities`, with its `condition`. The sum over the port lines is the number in the closing note `N record(s) left out`. `vuln lookup -json` gives the same count under the same name. Absent when there is none |
| `ruled_out` | The published vulnerabilities known to be exploited whose condition the scan ruled out for this port; see below. None of them is a match: none is in `vulnerabilities` and none is counted by `vulnerabilities_matched`. No limit shortens the list. Absent when there is none |
| `ruled_out_total` | How many published vulnerabilities the scan ruled out for this port in all, known to be exploited or not. None of them is a match. The sum over the port lines is the number in the closing note `N record(s) ruled out`. `vuln lookup -json` gives the same count under the same name. Absent when there is none |
| `ruled_out_known_exploited` | How many entries `ruled_out` holds: those of `ruled_out_total` that are known to be exploited. The rest of `ruled_out_total` are listed nowhere. It is part of no count of matches. Absent when there is none |
| `evidence` | The answer the identification came from; see below |
| `answers` | Every probe's answer, each in the form of `evidence`, when no specific fingerprint matched, so the service can be described to the database |

`tls`:

| Key | Meaning |
|---|---|
| `version` | The negotiated protocol, for example `TLS 1.3` |
| `cipher_suite` | The IANA name of the negotiated suite |
| `key_exchange` | The negotiated group, for example `X25519MLKEM768`; absent when the handshake used RSA key transport |
| `alpn` | The application protocol the server selected |
| `certificate` | The server's leaf certificate: `subject` and `issuer` (distinguished names), `dns_names` (alternative names), `key_type` and `key_bits`, `not_before` and `not_after` (the validity period, UTC), `expired` and `self_signed` |

`ssh` (RFC 4253):

| Key | Meaning |
|---|---|
| `protocol` | The protocol version from the identification string |
| `software` | The software version field as sent, for example `OpenSSH_9.6p1` |
| `comment` | The comment field as sent, for example `Ubuntu-3ubuntu13.20` |
| `distribution`, `package_revision` | Read from the comment when a distribution's build names itself there |
| `key_exchange`, `host_keys`, `ciphers`, `macs`, `compression` | The algorithm lists the server offers, in its order of preference |

`http`:

| Key | Meaning |
|---|---|
| `status` | The status code of the answer to `GET /` |
| `title` | The page's title, trimmed and bounded |
| `server`, `powered_by`, `content_type` | The response headers of those names, as sent |
| `generator` | The page's generator meta element |
| `location` | Where a redirect answer points |
| `methods` | The request methods the server says it allows |
| `headers` | Further response headers worth reporting, by name |

Each entry of `vulnerabilities`:

| Key | Meaning |
|---|---|
| `id` | The public identifier |
| `severity` | The published band: `critical`, `high`, `medium` or `low` |
| `score` | The published base score, 0 to 10 |
| `known_exploited` | `true` when the vulnerability is in the public catalogue of vulnerabilities known to be exploited |
| `likelihood` | The published probability of exploitation in the next 30 days, 0 to 1 |
| `match` | How it was matched: `version` means from the product and version alone; `product` means from the product alone, because the record names no release and no version was compared. A `product` match is always known to be exploited and always carries a `condition` that says so |
| `confirmed` | `false` for every match made without testing the service. Treat such a match as a lead to check |
| `published` | The publication date |
| `summary` | The first sentence of the published description |
| `product` | The product the entry is for, as the port names it: its own `product`, or the `product` of `via`. Present on every entry of a port that names more than one product, absent otherwise |
| `scope` | Which part of the product the published description names, when that is not the service itself: `client` (only client programs of the product), or `module:` followed by the optional module (`module:mod_http2`; several are separated by commas, in the order named). Absent when the description names neither, and for a product RaadMap has no list of parts for. An entry with a scope is still a lead; it is listed after those without one, unless it is known to be exploited, which is listed first whatever its scope |
| `condition` | A condition the record is published under that the scan neither established nor ruled out, in RaadMap's own words: for example `applies only on Alpine, which this scan did not establish`. Present only on an entry known to be exploited, which is listed whatever its condition; a record with such a condition that is not known to be exploited is not listed. Absent otherwise |

Each entry of `ruled_out`. It is a record known to be exploited that the
scan ruled out, so it has no `match` and no `confirmed`:

| Key | Meaning |
|---|---|
| `id`, `severity`, `score`, `likelihood`, `published`, `summary`, `product`, `scope` | As in an entry of `vulnerabilities` |
| `known_exploited` | Always `true`: only a record known to be exploited is listed once it is ruled out |
| `condition` | The condition the record is published under, in RaadMap's own words: for example `applies only on Windows` |
| `ruled_out_by` | What ruled the condition out and who stated it: the words that follow `ruled out because` in the readable report. In the example they are the last words of `Condition: applies only on Windows; ruled out because port 20022 of this address states Ubuntu.`, where another port of the address stated the system, and of `Condition: applies only on Windows; ruled out because the service on this port states Ubuntu.`, where the port's own service did. The system is named as the service stated it, without a release; when that is not the name a condition gives the same system, the condition's name follows in brackets, as in `Win64 (Windows)` |

`evidence`, and each entry of `answers`:

| Key | Meaning |
|---|---|
| `label` | Always `service response (untrusted, quoted as received)` |
| `probe` | The probe that drew the answer; [DATABASE.md](DATABASE.md) lists the probes |
| `over_tls` | `true` when the answer came inside a TLS session |
| `data` | Up to 256 bytes of the answer, quoted as section 1 describes |
| `truncated` | `true` when the answer was longer |

### A host's line

| Key | Meaning |
|---|---|
| `record` | Always `host` |
| `ip` | The address scanned |
| `name` | The name you gave for the address, when it was a name |
| `reverse_names` | The names the address resolves back to |
| `up` | `true` when the address answered: a connection attempt, accepted or refused, or one of the `methods` of local network discovery other than `neighbour-cache` |
| `latency_ms` | The median time an answer took, in milliseconds |
| `open`, `closed`, `filtered` | This address's ports by outcome. When they add up to fewer than the ports of the scan, the rest were never tried on this address |
| `os` | The operating systems its services state, most often stated first; what the services say, not a measurement |
| `os_cpe` | Product identifiers (CPE 2.3) for `os` |
| `neighbour` | What local network discovery learned of the device at the address; present only for an address on a network this machine is directly attached to. Section 6 lists its keys |

### A caveat's line

A caveat says what can have left the results of the run incomplete. It is
about the run as a whole and names no host. A run in which nothing went
wrong has no such line, so a reader that finds none knows that RaadMap
knew of nothing that could have hidden a host. This is the caveat's line
in the example of section 6, whose neighbour table holds two rows RaadMap
could not read:

<!-- run on the scripted network, file devices.jsonl, from "neighbour-table-partial": raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```json
{"record":"caveat","kind":"neighbour-table-partial","unread_rows":2,"text":"At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed over: a device in one of them can be missed. The rest of the table was read."}
```
<!-- /run -->

| Key | Meaning |
|---|---|
| `record` | Always `caveat` |
| `kind` | Which caveat it is, from the table below. Treat a kind you do not know as a caveat all the same, and show `text` |
| `unread_rows` | For `neighbour-table-partial`: how many rows of the neighbour table were passed over, at least. A run reads the table many times, and this is the most that any one reading left out; `text` says "at least" for that reason |
| `reason` | Why the thing went wrong, in the words of whatever reported it (the operating system, as a rule), when a reason is known |
| `text` | The caveat in a sentence, in RaadMap's own words, with the reason after it when there is one. It is the closing note of the text report, without its `Note:`, and whole where that note is cut for its length |

| `kind` | Meaning |
|---|---|
| `neighbour-table-partial` | Rows of the operating system's neighbour table were in a form RaadMap could not read. They were passed over and the rest of the table was read. A device in such a row is found by its other answers or not at all |
| `neighbour-table-unread` | A sweep could not read the neighbour table: the system refused, or RaadMap has no reader for this system. The devices that sweep looked for were then found only by what they answered (an echo request, a datagram, a connection), and a device that answers none of those was missed. `reason` says why the table could not be read |
| `ipv6-search-table-unread` | The search for IPv6 devices, which a local network discovery with no target makes before it sweeps, could not read the neighbour table. The IPv6 devices the system already knew of were then not looked for, only those that answered the all-nodes request. It says nothing of the sweeps of the run, which read the table for themselves: one that could not has the caveat above. `reason` says why the table could not be read |

A run can carry more than one, each once. All of them come from local
network discovery, which reads the table whenever a target is on a network
this machine is directly attached to, also inside an ordinary scan
([DISCOVERY.md](DISCOVERY.md)). A run that asked for the table by name
(`--local-network`, `-PR`) is refused outright when the table cannot be
read at all, and writes no report.

A key whose value is empty is left out. These are always written:

| In | Always written |
|---|---|
| A port's line | `host`, `ip`, `port`, `protocol`, `state` and `service` |
| A host's line | `record`, `ip`, `up`, `open`, `closed` and `filtered` |
| A caveat's line | `record`, `kind` and `text` |
| `tls` | `version` and `cipher_suite` |
| `certificate` | Everything but `dns_names` and `key_bits` |
| `via` | `product` and `fingerprint_id` |
| Each entry of `vulnerabilities` | `id`, `match` and `confirmed` |
| `evidence` | Everything but `over_tls` |
| Each entry of a neighbour's `names` | `name` and `source` |

## 4. The XML document

The XML document follows the layout of Nmap's XML results, which many tools
already read, so that such a tool can read a RaadMap scan without change.
The layout's element and attribute names are those of a result file, and
nothing is taken from another scanner's source or document type definition;
see [CLEAN_ROOM.md](../CLEAN_ROOM.md). The root element
keeps the name those tools look for, `nmaprun`, and its `scanner` attribute
says `raadmap`.

What RaadMap knows beyond that layout is carried in elements of its own
namespace, `https://github.com/cortextrace/raadmap/xmlns/1`, under the
prefix `raad`. A reader of the common layout meets no name it knows there and
skips them. Every value in them is an attribute and none carries text, so a
stylesheet that prints the text of elements it does not know prints nothing
extra. Together the two parts carry everything the JSON lines do.

<!-- run file scan.xml: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1 -->
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- RaadMap 0.1.0-dev scan report, started Wed Dec 16 23:39:56 2026 -->
<nmaprun scanner="raadmap" args="raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1" start="1797424796" startstr="Wed Dec 16 23:39:56 2026" version="0.1.0-dev" xmloutputversion="1.05" xmlns:raad="https://github.com/cortextrace/raadmap/xmlns/1">
  <scaninfo type="connect" protocol="tcp" numservices="10" services="20020-20029"></scaninfo>
  <verbose level="0"></verbose>
  <debugging level="0"></debugging>
  <host starttime="1797424796" endtime="1797424800">
    <status state="up" reason="syn-ack" reason_ttl="0"></status>
    <address addr="127.0.0.1" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <ports>
      <extraports state="closed" count="7">
        <extrareasons reason="conn-refused" count="7" proto="tcp" ports="20020-20021,20023,20025-20027,20029"></extrareasons>
      </extraports>
      <port protocol="tcp" portid="20022">
        <state state="open" reason="syn-ack" reason_ttl="0"></state>
        <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu 3ubuntu13.20; protocol 2.0" ostype="Ubuntu" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:9.6:p1</cpe>
          <cpe>cpe:/o:canonical:ubuntu_linux</cpe>
        </service>
        <raad:portdetail service="ssh" info="Ubuntu-3ubuntu13.20; protocol 2.0" reason="connected" fingerprint_id="openssh-ubuntu-banner" vulnerabilities_matched="6" vulnerabilities_scoped="2" ruled_out_total="2" ruled_out_known_exploited="1">
          <raad:ssh protocol="2.0" software="OpenSSH_9.6p1" comment="Ubuntu-3ubuntu13.20" distribution="Ubuntu" package_revision="3ubuntu13.20">
            <raad:key_exchange name="sntrup761x25519-sha512@openssh.com" post_quantum="true"></raad:key_exchange>
            <raad:key_exchange name="curve25519-sha256" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="curve25519-sha256@libssh.org" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="ecdh-sha2-nistp256" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="ecdh-sha2-nistp384" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="ecdh-sha2-nistp521" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="diffie-hellman-group-exchange-sha256" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="diffie-hellman-group16-sha512" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="diffie-hellman-group18-sha512" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="diffie-hellman-group14-sha256" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="ext-info-s" post_quantum="false"></raad:key_exchange>
            <raad:key_exchange name="kex-strict-s-v00@openssh.com" post_quantum="false"></raad:key_exchange>
            <raad:host_key name="rsa-sha2-512"></raad:host_key>
            <raad:host_key name="rsa-sha2-256"></raad:host_key>
            <raad:host_key name="ecdsa-sha2-nistp256"></raad:host_key>
            <raad:host_key name="ssh-ed25519"></raad:host_key>
            <raad:cipher name="chacha20-poly1305@openssh.com"></raad:cipher>
            <raad:cipher name="aes128-ctr"></raad:cipher>
            <raad:cipher name="aes192-ctr"></raad:cipher>
            <raad:cipher name="aes256-ctr"></raad:cipher>
            <raad:cipher name="aes128-gcm@openssh.com"></raad:cipher>
            <raad:cipher name="aes256-gcm@openssh.com"></raad:cipher>
            <raad:mac name="umac-64-etm@openssh.com"></raad:mac>
            <raad:mac name="umac-128-etm@openssh.com"></raad:mac>
            <raad:mac name="hmac-sha2-256-etm@openssh.com"></raad:mac>
            <raad:mac name="hmac-sha2-512-etm@openssh.com"></raad:mac>
            <raad:mac name="hmac-sha1-etm@openssh.com"></raad:mac>
            <raad:mac name="umac-64@openssh.com"></raad:mac>
            <raad:mac name="umac-128@openssh.com"></raad:mac>
            <raad:mac name="hmac-sha2-256"></raad:mac>
            <raad:mac name="hmac-sha2-512"></raad:mac>
            <raad:mac name="hmac-sha1"></raad:mac>
            <raad:compression name="none"></raad:compression>
            <raad:compression name="zlib@openssh.com"></raad:compression>
          </raad:ssh>
          <raad:cpe23 name="cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"></raad:cpe23>
          <raad:cpe23 name="cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"></raad:cpe23>
          <raad:vulnerability id="CVE-2099-0101" severity="critical" score="9.8" known_exploited="true" likelihood="0.942" match="version" confirmed="false" published="2099-01-02" summary="Invented example: sshd runs code for a remote client before it signs in."></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0102" severity="high" score="8.1" known_exploited="true" likelihood="0.61" match="version" confirmed="false" published="2099-06-07" summary="Invented example: sshd skips a check when it is built against one C library." condition="applies only on Alpine, which this scan did not establish"></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0104" severity="medium" score="5.9" known_exploited="false" likelihood="0.0123" match="version" confirmed="false" published="2099-02-03" summary="Invented example: sshd accepts a weakened handshake."></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0105" severity="critical" score="9.9" known_exploited="false" likelihood="0.004" match="version" confirmed="false" published="2099-04-05" summary="Invented example: scp trusts a file name that the other side sends." scope="client"></raad:vulnerability>
          <raad:ruled_out id="CVE-2099-0103" severity="high" score="7.5" known_exploited="true" likelihood="0.87" published="2099-07-08" summary="Invented example: sshd follows a crafted path on one operating system." condition="applies only on Windows" ruled_out_by="the service on this port states Ubuntu"></raad:ruled_out>
          <raad:evidence label="service response (untrusted, quoted as received)" probe="greeting" data="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n" truncated="false"></raad:evidence>
        </raad:portdetail>
      </port>
      <port protocol="tcp" portid="20024">
        <state state="open" reason="syn-ack" reason_ttl="0"></state>
        <service name="http" product="Jenkins" version="2.479.3" extrainfo="sign-in required" tunnel="ssl" method="probed" conf="10">
          <cpe>cpe:/a:jenkins:jenkins:2.479.3</cpe>
          <cpe>cpe:/a:f5:nginx:1.27.5</cpe>
          <cpe>cpe:/a:f5:nginx_open_source:1.27.5</cpe>
        </service>
        <raad:portdetail service="http" info="sign-in required" reason="connected" fingerprint_id="jenkins-version-header" vulnerabilities_matched="4" vulnerabilities_scoped="1" conditional="1" ruled_out_total="1" ruled_out_known_exploited="1">
          <raad:via product="nginx" version="1.27.5" fingerprint_id="nginx-server-header"></raad:via>
          <raad:http status="403" server="nginx/1.27.5" content_type="text/html;charset=utf-8">
            <raad:method name="GET"></raad:method>
            <raad:header name="Set-Cookie" value="JSESSIONID.408c3222 (HttpOnly)"></raad:header>
            <raad:header name="X-Content-Type-Options" value="nosniff"></raad:header>
          </raad:http>
          <raad:tls version="TLS 1.3" cipher_suite="TLS_AES_128_GCM_SHA256" key_exchange="X25519MLKEM768" post_quantum="true" alpn="http/1.1">
            <raad:certificate subject="CN=web.lab.test" issuer="CN=web.lab.test" key_type="ECDSA" key_bits="256" not_before="2026-01-01T00:00:00Z" not_after="2099-01-01T00:00:00Z" expired="false" self_signed="true">
              <raad:dns_name name="web.lab.test"></raad:dns_name>
            </raad:certificate>
          </raad:tls>
          <raad:cpe23 name="cpe:2.3:a:jenkins:jenkins:2.479.3:*:*:*:*:*:*:*"></raad:cpe23>
          <raad:cpe23 name="cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*"></raad:cpe23>
          <raad:cpe23 name="cpe:2.3:a:f5:nginx_open_source:1.27.5:*:*:*:*:*:*:*"></raad:cpe23>
          <raad:vulnerability id="CVE-2099-0302" severity="critical" score="9.1" known_exploited="true" likelihood="0.45" match="product" confirmed="false" published="2099-08-10" summary="Invented example: the installer leaves a set-up account switched on." product="Jenkins" condition="the record names no release of the product, so the version was not compared"></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0203" severity="high" score="7.5" known_exploited="false" likelihood="0.031" match="version" confirmed="false" published="2099-03-05" summary="Invented example: the server reads a request line that is too long." product="nginx"></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0301" severity="medium" score="6.5" known_exploited="false" likelihood="0.31" match="version" confirmed="false" published="2099-03-04" summary="Invented example: the sign-in page discloses part of the configuration." product="Jenkins"></raad:vulnerability>
          <raad:vulnerability id="CVE-2099-0201" severity="high" score="8.2" known_exploited="false" likelihood="0.02" match="version" confirmed="false" published="2099-05-06" summary="Invented example: ngx_http_mp4_module reads past the end of a crafted file." product="nginx" scope="module:ngx_http_mp4_module"></raad:vulnerability>
          <raad:ruled_out id="CVE-2099-0202" severity="high" score="8.8" known_exploited="true" likelihood="0.72" published="2099-07-09" summary="Invented example: ngx_http_dav_module follows a crafted path on one operating system." product="nginx" scope="module:ngx_http_dav_module" condition="applies only on Windows" ruled_out_by="port 20022 of this address states Ubuntu"></raad:ruled_out>
          <raad:evidence label="service response (untrusted, quoted as received)" probe="http-get" over_tls="true" data="HTTP/1.1 403 Forbidden\r\nServer: nginx/1.27.5\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: JSESSIONID.408c3222=node0labexamplesession0000000000.node0; Path=/; HttpOnly\r\nExpires: Thu, 01 Jan 1970 00:00:00 GMT\r\nContent-Type: text/html;charset=utf-8\r\nX-Hudson" truncated="true"></raad:evidence>
        </raad:portdetail>
      </port>
      <port protocol="tcp" portid="20028">
        <state state="open" reason="syn-ack" reason_ttl="0"></state>
        <service name="http" product="HTTP server" method="probed" conf="10"></service>
        <raad:portdetail service="http" reason="connected" fingerprint_id="http-generic">
          <raad:http status="200" title="Lab shop" content_type="text/html">
            <raad:method name="GET"></raad:method>
          </raad:http>
          <raad:evidence label="service response (untrusted, quoted as received)" probe="http-get" data="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 172\r\nConnection: close\r\n\r\n&lt;!doctype html&gt;\n&lt;html&gt;\n&lt;head&gt;\n&lt;title&gt;Lab shop&lt;/title&gt;\n&lt;/head&gt;\n&lt;body&gt;\n&lt;p&gt;An item for sale in the lab shop.&lt;/p&gt;\n&lt;p&gt;Another item for sale in the lab shop.&lt;/p&gt;\n&lt;/body&gt;\n&lt;/html&gt;\n" truncated="false"></raad:evidence>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get" data="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 172\r\nConnection: close\r\n\r\n&lt;!doctype html&gt;\n&lt;html&gt;\n&lt;head&gt;\n&lt;title&gt;Lab shop&lt;/title&gt;\n&lt;/head&gt;\n&lt;body&gt;\n&lt;p&gt;An item for sale in the lab shop.&lt;/p&gt;\n&lt;p&gt;Another item for sale in the lab shop.&lt;/p&gt;\n&lt;/body&gt;\n&lt;/html&gt;\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-version" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-api-health" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-api-version" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-api-v1-version" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-vault-health" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-consul-version" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-get-v2" data="HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNot found.\n" truncated="false"></raad:answer>
          <raad:answer label="service response (untrusted, quoted as received)" probe="http-options" data="HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" truncated="false"></raad:answer>
        </raad:portdetail>
      </port>
    </ports>
    <times srtt="108" rttvar="0" to="0"></times>
    <raad:hostdetail up="true" latency_ms="0.108" open="3" closed="7" filtered="0">
      <raad:stated_os name="Ubuntu"></raad:stated_os>
      <raad:os_cpe name="cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"></raad:os_cpe>
    </raad:hostdetail>
  </host>
  <runstats>
    <finished time="1797424800" timestr="Wed Dec 16 23:40:00 2026" summary="RaadMap done at Wed Dec 16 23:40:00 2026; 1 address (1 up) scanned in 4.11 seconds" elapsed="4.11" exit="success"></finished>
    <hosts up="1" down="0" total="1"></hosts>
    <raad:totals hosts="1" ports="10" open="3" closed="7" filtered="0" conditional="1" ruled_out_total="3" ruled_out_known_exploited="2"></raad:totals>
  </runstats>
</nmaprun>
```
<!-- /run -->

### The common layout

| Element | Attributes | Meaning |
|---|---|---|
| `nmaprun` | `scanner`, `args`, `start`, `startstr`, `version`, `xmloutputversion`, `xmlns:raad` | The scan. `scanner` is `raadmap`, `args` the command line, `start` the start in seconds since 1970 and `startstr` the same moment in words, `version` RaadMap's version, `xmloutputversion` the version of the layout followed (`1.05`), and `xmlns:raad` declares the namespace of RaadMap's own elements |
| `scaninfo` | `type`, `protocol`, `numservices`, `services` | How the ports were scanned: always `connect` over `tcp`; how many ports were tried on each address, and which, as ranges (`services` is empty when the list is not recorded) |
| `verbose`, `debugging` | `level` | Always `0`; present because readers expect them |
| `host` | `starttime`, `endtime` | One address. The times are those of the whole scan |
| `status` | `state`, `reason`, `reason_ttl` | `up` or `down`. The reason is `syn-ack` when a port accepted a connection, `conn-refused` when ports only refused, and `no-response` for an address that did not answer. When no port of the scan answered and local network discovery found the device, the reason is RaadMap's own word for how: `neighbour-table`, `echo`, `datagram` or `multicast` (section 6). `reason_ttl` is always `0` |
| `address` | `addr`, `addrtype` | The address and `ipv4` or `ipv6` |
| `hostnames`, `hostname` | `name`, `type` | The address's names: type `user` for the name you gave and `PTR` for a name it resolves back to |
| `ports` | | The address's ports |
| `extraports`, `extrareasons` | `state`, `count`; `reason`, `count`, `proto`, `ports` | How many ports in a state are not listed and why. `ports` names them as ranges when the list of ports scanned is recorded and a single state accounts for all of them |
| `port` | `protocol`, `portid` | One listed port |
| `state` | `state`, `reason`, `reason_ttl` | The port's state and why; see the table of reasons below |
| `service` | `name`, `product`, `version`, `extrainfo`, `ostype`, `tunnel`, `method`, `conf` | What runs on the port. `extrainfo` holds the distribution build and the short extra detail, as the text report's `VERSION` column puts them; `ostype` the operating system the service states; `tunnel` is `ssl` when the service runs inside TLS. `method` is `probed` with `conf` 10 when the service was identified from its own answers, and `table` with `conf` 3 when `name` is only a guess from the port number. The element is absent when the service is unknown and the number suggests nothing |
| `cpe` | | Under `service`: a product identifier in its URI form, for example `cpe:/a:openbsd:openssh:9.6:p1`. This is the one element that carries text |
| `times` | `srtt`, `rttvar`, `to` | `srtt` is the median latency in microseconds. `rttvar` and `to` are always `0`: RaadMap measures no variance and adapts no timeout |
| `runstats`, `finished`, `hosts` | `time`, `timestr`, `summary`, `elapsed`, `exit`; `up`, `down`, `total` | When the scan finished, a closing sentence, its duration in seconds, `success`, and the addresses by whether they answered |

The reason a port is in its state, in the words readers of the layout know:

| RaadMap's reason | `reason` on `state` |
|---|---|
| `connected` | `syn-ack` |
| `refused` | `conn-refused` |
| `no-answer` | `no-response` |
| `unreachable` | `unreachable` |

RaadMap's own word is kept on `raad:portdetail`.

### RaadMap's own elements

Their attribute names are the JSON keys of section 3, with the same
meanings. A JSON list becomes one element per item.

| Element | Under | Attributes |
|---|---|---|
| `raad:portdetail` | `port` | `service`, `service_guess`, `info`, `reason`, `fingerprint_id`, `stopped_on_budget` (written only when true), and `vulnerabilities_matched`, `vulnerabilities_scoped`, `conditional`, `ruled_out_total` and `ruled_out_known_exploited`, each written only when above zero |
| `raad:via` | `raad:portdetail` | `product`, `version`, `fingerprint_id` |
| `raad:ssh` | `raad:portdetail` | `protocol`, `software`, `comment`, `distribution`, `package_revision` |
| `raad:key_exchange` | `raad:ssh` | `name`, and `post_quantum`: whether the method uses a post-quantum algorithm |
| `raad:host_key`, `raad:cipher`, `raad:mac`, `raad:compression` | `raad:ssh` | `name` |
| `raad:http` | `raad:portdetail` | `status`, `title`, `server`, `powered_by`, `content_type`, `generator`, `location` |
| `raad:method` | `raad:http` | `name` |
| `raad:header` | `raad:http` | `name`, `value`; in name order |
| `raad:tls` | `raad:portdetail` | `version`, `cipher_suite`, `key_exchange`, `post_quantum`, `alpn` |
| `raad:certificate` | `raad:tls` | `subject`, `issuer`, `key_type`, `key_bits`, `not_before`, `not_after`, `expired`, `self_signed` |
| `raad:dns_name` | `raad:certificate` | `name` |
| `raad:cpe23` | `raad:portdetail` | `name`: a product identifier in CPE 2.3 form, as the JSON key `cpe` holds it |
| `raad:vulnerability` | `raad:portdetail` | `id`, `severity`, `score`, `known_exploited`, `likelihood`, `match`, `confirmed`, `published`, `summary`, and `product`, `scope` and `condition`, each written only when set. The elements are in reporting order |
| `raad:ruled_out` | `raad:portdetail`, after the `raad:vulnerability` elements | `id`, `severity`, `score`, `known_exploited` (always `true`), `likelihood`, `published`, `summary`, `product` and `scope` (each written only when set), `condition` and `ruled_out_by`. One element for each record known to be exploited whose condition the scan ruled out, the highest score first |
| `raad:evidence`, `raad:answer` | `raad:portdetail` | `label`, `probe`, `over_tls`, `data`, `truncated` |
| `raad:hostdetail` | `host` | `up`, `latency_ms`, `open`, `closed`, `filtered`, and `untested`: how many of the scan's ports were never tried on the address, written only when there are any |
| `raad:reverse_name`, `raad:stated_os`, `raad:os_cpe` | `raad:hostdetail` | `name`: the entries of the JSON keys `reverse_names`, `os` and `os_cpe` |
| `raad:neighbour` | `raad:hostdetail` | `hardware_address`, `address_kind`, `vendor`, `interface`, `maker`, `model`, `workgroup`: the JSON keys of `neighbour` (section 6) |
| `raad:found_by` | `raad:neighbour` | `name`: one entry of the JSON key `methods` |
| `raad:device_name` | `raad:neighbour` | `name`, `source`: one entry of the JSON key `names` |
| `raad:announced_service` | `raad:neighbour` | `name`: one entry of the JSON key `services` |
| `raad:totals` | `runstats` | `hosts`, `ports`, `open`, `closed`, `filtered`: the scan's totals. Then `conditional`, `ruled_out_total` and `ruled_out_known_exploited`, each written only when above zero: the sums, over every port, of the `raad:portdetail` attributes of those names, which are the numbers the text report gives in its closing notes |
| `raad:caveat` | `runstats` | `kind`, `unread_rows`, `reason`, `text`: one caveat of the run, the keys of a caveat's JSON line (section 3). One element for each caveat, after `raad:totals`; none when the run has no caveat |

Notes for anyone writing a reader:

- `version` on `service` is the version alone (`9.6p1`); the distribution
  build is in `extrainfo` and, exactly, on `raad:ssh`.
- The `cpe` element holds the URI form because readers of the layout expect
  it; `raad:cpe23` holds the CPE 2.3 form RaadMap stores. The conversion
  follows the CPE Naming Specification 2.3 (NIST IR 7695, section 6.1.2).
- A `confirmed="false"` on `raad:vulnerability` marks a lead no test
  confirmed. Do not present it as a finding.
- A `raad:caveat` under `runstats` says that the results can be incomplete,
  for example that a device may have been missed because the neighbour
  table could not be read whole. The common layout has no place for it, so
  a reader that knows only that layout does not see it. The example of
  section 6 carries one.
- A `scope` on `raad:vulnerability` says the published description places the
  fault in the product's client programs (`client`) or in an optional module
  (`module:` and its name), not in the service on the port. Such an entry
  is still a lead; rank it after those without a scope, as the text report
  does, unless it is known to be exploited, which ranks first whatever its
  scope.
- A `condition` on `raad:vulnerability` says the entry's record is published
  under a condition the scan neither established nor ruled out, for example
  only on one operating system. Only an entry known to be exploited carries
  one. Show the condition with the entry.
- `vulnerabilities_matched` on `raad:portdetail` is how many vulnerabilities
  matched the port in all, and `vulnerabilities_scoped` how many of them
  carry a scope. When more matched than there are `raad:vulnerability`
  elements, the limit for one port left the rest out; none of those is
  known to be exploited.
- A `raad:ruled_out` element is not a match and carries no `match` and no
  `confirmed`. Its record is known to be exploited and published for one
  operating system only, and a service of the address states a system of
  another family. `condition` gives the condition and `ruled_out_by` what
  ruled it out, naming the port that stated the system. Show it apart from
  the matches, with both, and count it with none of them:
  `ruled_out_known_exploited` on `raad:portdetail` is its own count.
- `ruled_out_total` on `raad:portdetail` is how many records the scan ruled
  out for the port in all; those of them that are not known to be exploited
  are counted there and listed nowhere. `conditional` is how many records
  were left out for the port because their condition was neither
  established nor ruled out; none of those is known to be exploited. Neither
  is a count of matches. `raad:totals` under `runstats` carries the sums of
  both, and of `ruled_out_known_exploited`, over the scan.
- `product` names the product an entry is for when the port names two; the
  `cpe` and `raad:cpe23` elements of such a port list both products.
- The document opens with an XML declaration, a document type line naming
  the root element, and a comment. It references no stylesheet and no
  document type definition.

## 5. The line form

For `grep`, `awk` and `cut`. The first and last lines begin with `#` and
give the scan's start, command line and totals. Between them each address
has one or two lines, the fields of each separated by tabs:

- its **status line**, always: the address and whether it is up, and
  nothing else. Tools search these lines to list the hosts that are up;
- then, when the scan learned anything more of the address, **one line
  with the rest**: its ports, all on that line, and the other fields of the
  table below.

<!-- run file scan.grep: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1 -->
```text
# RaadMap 0.1.0-dev scan started Wed Dec 16 23:39:56 2026 as: raadmap -n -p 20020-20029 --vuln-limit 4 -oA scan 127.0.0.1
Host: 127.0.0.1 ()	Status: Up
Host: 127.0.0.1 ()	Ports: 20022/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)/, 20024/open/tcp//ssl|http//Jenkins 2.479.3 (sign-in required)/, 20028/open/tcp//http//HTTP server/	Ignored State: closed (7)	OS: Ubuntu
# RaadMap done at Wed Dec 16 23:40:00 2026 -- 1 address (1 up) scanned in 4.11 seconds
```
<!-- /run -->

| Field | Line | Meaning |
|---|---|---|
| `Host: 127.0.0.1 ()` | Both | Always first: the address, then in brackets the name it goes by. That is the name you gave or, when you gave an address, the first name the address resolves back to (the other formats list every one). The brackets are empty here, because the example was given an address and run with `-n`, which skips that lookup |
| `Status: Up` | Status line | `Up` or `Down`. The status line holds this field and `Host:` only, so a search can be anchored at either end of the line |
| `Ports:` | Second | The listed ports, separated by a comma and a space. Absent when no port is listed |
| `Ignored State: closed (7)` | Second | How many ports in a state are not listed; one such field per state |
| `OS: Ubuntu` | Second | The operating systems the address's services state, separated by `; ` when there are several |
| `Hardware Address:` | Second | The hardware address of a device local network discovery found, then in brackets the organisation its block is assigned to (empty brackets when none is known). Absent when no hardware address is known |
| `Found By:` | Second | The ways local network discovery found the device, separated by `; ` (section 6). Absent when it found none |

An address of which nothing but its status is known, as after `-sn` on a
network this machine is not attached to, has its status line alone.

Each port is seven values, each followed by a slash. The field of the
example begins with its first port,
`Ports: 20022/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (protocol 2.0)/`:

| Position | Value |
|---|---|
| 1 | Port number |
| 2 | State: `open`, `closed` or `filtered` |
| 3 | Protocol |
| 4 | Owner: always empty |
| 5 | Service, as the text report's `SERVICE` column, except that a service inside TLS is written `ssl\|http`, the label line tools search for |
| 6 | RPC information: always empty |
| 7 | Version, as the text report's `VERSION` column |

Because the slash separates a port's values and the comma separates ports,
a slash in text a service supplied is written `|` and a comma `;`. A tab or
a line break is written `\t` or `\n`. Every field begins with its label, a
colon and a space (`Status: Up`), so a colon in such text loses the space
after it: a product that calls itself `x Status: Down` is written
`x Status:Down`. So nothing a service, a device or a name server sends can
add a port, a field or a line, even for a tool that searches the whole
line.

This format carries less than the others: no SSH, HTTP or TLS detail, no
vulnerabilities, no quoted answers, one name for an address and, of a
device on the local network, its hardware address, maker and the ways it
was found but not the names it gives itself.

It carries no notes either, and so **no caveat of the run**: every line
between the two comments is a host's, which is what the tools that read
this form count on. Nothing in it says that the neighbour table was read
in part or not at all, and that a device may therefore have been missed.
When that matters, write the JSON lines or the XML beside it (`-oJ`,
`-oX`, or `-oA` for every format) and look there for a caveat, or read the
closing notes of the text report.

Examples:

```sh
# Addresses that answered
awk '/Status: Up$/{print $2}' scan.grep

# The same with the name of each, as "address (name)"
grep 'Status: Up$' scan.grep | cut -f1 | cut -d' ' -f2-

# Every open port with its service
grep -oE '[0-9]+/open/tcp//[^/]*' scan.grep

# Addresses with an SSH server
grep -E '[0-9]+/open/tcp//ssh/' scan.grep | cut -d' ' -f2
```

## 6. Devices on the local network

On a network this machine is directly attached to, RaadMap can find a
device without any of its ports answering: the device must answer address
resolution to be spoken to at all, and the operating system keeps what it
learns, the device's hardware address, in its neighbour table.
[DISCOVERY.md](DISCOVERY.md) explains how the devices are found; this
section describes how they are reported. An address that local network
discovery learned something of carries a neighbour, in every format.

The example is a discovery of five addresses on the laboratory's scripted
network (see the top of this page): a gateway, a telephone that answers
address resolution and nothing else and hides its maker behind a randomised
hardware address, a printer that says a good deal of itself, a device this
system remembers from before the run, and an address nothing is at. The
addresses are reserved for documentation (RFC 5737), the hardware addresses
come from the block reserved for it (RFC 7042), and the makers and names
are invented. The command names its range because the range is not a
private one, and a discovery with no target sweeps private ranges only. It
is kept to one pass (`--discovery-passes 1`), and so makes no connection
attempt, and to no reverse lookup (`-n`): a scripted network answers
neither. Two rows of the scripted neighbour table are in a form RaadMap
cannot read, so the run carries a caveat, in every format that has a place
for one.

<!-- run on the scripted network: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```text
RaadMap 0.1.0-dev scan report
Started: 2026-12-16 19:47:35 AEDT
Command: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5

Scan report for 192.0.2.1
Host is up (1 ms median latency).
Hardware address: 00:00:5e:00:53:01 (Example Networks)
Found by: echo, neighbour-table (interface en0)
Device names: gateway.local (mdns)

Scan report for 192.0.2.2
Host is up.
Hardware address: 02:00:5e:00:53:2a (set locally or randomised, so it names no maker)
Found by: neighbour-table (interface en0)

Scan report for 192.0.2.3
Host is up (1 ms median latency).
Hardware address: 00:00:5e:00:53:03 (Example Networks)
Found by: echo, neighbour-table (interface en0)
Device names: lab-printer.local (mdns), LABPRINTER (netbios)
Device: maker Example Networks, model Lab Printer 9
Services announced: _ipp._tcp, _http._tcp
Workgroup: LAB

Scan report for 192.0.2.4
Host did not answer. Its hardware address was in this system's neighbour table from before the scan,
so the device was on the network recently.
Hardware address: 00:00:5e:00:53:04 (Example Networks)
Found by: neighbour-cache (interface en0)

Scan report for 192.0.2.5
Host did not answer.

Devices on the local network
ADDRESS    HARDWARE ADDRESS   VENDOR            INTERFACE  LATENCY  FOUND BY               NAMES
192.0.2.1  00:00:5e:00:53:01  Example Networks  en0        1 ms     echo, neighbour-table  gateway.local
192.0.2.2  02:00:5e:00:53:2a  (set locally)     en0                 neighbour-table
192.0.2.3  00:00:5e:00:53:03  Example Networks  en0        1 ms     echo, neighbour-table  lab-printer.local, LABPRINTER
192.0.2.4  00:00:5e:00:53:04  Example Networks  en0                 neighbour-cache
4 devices listed; 3 answered during the scan, 1 did not and is known only from this system's
neighbour table.

RaadMap done: 5 addresses scanned (3 up), no port scanned.
Note: At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed
       over: a device in one of them can be missed. The rest of the table was read.
Finished: 2026-12-16 19:47:35 AEDT
Elapsed: 72ms
```
<!-- /run -->

Under an address, after its reverse names:

| Line | Meaning |
|---|---|
| `Hardware address:` | The device's hardware address and, in brackets, the organisation the IEEE registry assigns its block to. An address that was set by software or randomised for privacy names no maker, and the brackets say so. With no registry downloaded the brackets are left out |
| `Found by:` | The ways the device was found, in the order tried (the table below), then in brackets the local interface it was seen on |
| `Device names:` | The names the device goes by, each followed in brackets by where the name came from |
| `Device:` | The maker and model the device's own description states |
| `Services announced:` | The service types the device announces on the local network |
| `Workgroup:` | The workgroup or domain in the device's NetBIOS name table |

**The table of devices** closes the list of addresses when any address
carries a neighbour. It has one row for each, never broken: the address,
its hardware address, the maker (`(set locally)` for an address that names
none), the interface, the latency when an answer could be timed, the ways
it was found and its names, the reverse names first. Long makers and lists
of names are cut there, and given in full under the address. The line
after it counts the devices listed, those that answered during the scan and
those known only from the neighbour table.

The ways a device is found, as `Found by:`, the JSON key `methods`, the XML
element `raad:found_by` and the line form's `Found By:` name them:

| Word | Meaning |
|---|---|
| `neighbour-table` | The operating system resolved the device's hardware address during the scan, or confirmed it within the minute before: the device answered address resolution, which it does even when it filters every port |
| `echo` | The device answered an echo request |
| `datagram` | The device answered an ordinary datagram by reporting that nothing listens on the port it was sent to |
| `connection` | A port of the device accepted or refused a connection |
| `multicast` | The device answered a query sent to a multicast group of the local network |
| `neighbour-cache` | The operating system held the device's hardware address from before the scan, and the device gave no answer during it. It was on the network recently and may have left. This word alone never makes an address up |

<!-- run on the scripted network, file devices.jsonl: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```json
{"record":"host","ip":"192.0.2.1","up":true,"latency_ms":1,"open":0,"closed":0,"filtered":0,"neighbour":{"hardware_address":"00:00:5e:00:53:01","address_kind":"universal","vendor":"Example Networks","interface":"en0","methods":["echo","neighbour-table"],"names":[{"name":"gateway.local","source":"mdns"}]}}
{"record":"host","ip":"192.0.2.2","up":true,"open":0,"closed":0,"filtered":0,"neighbour":{"hardware_address":"02:00:5e:00:53:2a","address_kind":"local","interface":"en0","methods":["neighbour-table"]}}
{"record":"host","ip":"192.0.2.3","up":true,"latency_ms":1,"open":0,"closed":0,"filtered":0,"neighbour":{"hardware_address":"00:00:5e:00:53:03","address_kind":"universal","vendor":"Example Networks","interface":"en0","methods":["echo","neighbour-table"],"names":[{"name":"lab-printer.local","source":"mdns"},{"name":"LABPRINTER","source":"netbios"}],"maker":"Example Networks","model":"Lab Printer 9","services":["_ipp._tcp","_http._tcp"],"workgroup":"LAB"}}
{"record":"host","ip":"192.0.2.4","up":false,"open":0,"closed":0,"filtered":0,"neighbour":{"hardware_address":"00:00:5e:00:53:04","address_kind":"universal","vendor":"Example Networks","interface":"en0","methods":["neighbour-cache"]}}
{"record":"host","ip":"192.0.2.5","up":false,"open":0,"closed":0,"filtered":0}
{"record":"caveat","kind":"neighbour-table-partial","unread_rows":2,"text":"At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed over: a device in one of them can be missed. The rest of the table was read."}
```
<!-- /run -->

`neighbour`, on a host's line:

| Key | Meaning |
|---|---|
| `hardware_address` | The device's hardware address, in lower case with colons |
| `address_kind` | `universal` for an address from a block the IEEE assigned to a maker, `local` for one set by software or randomised for privacy, which names no maker |
| `vendor` | The organisation the IEEE registry assigns the block to. Absent for a `local` address and when the registry has not been downloaded |
| `interface` | The local network interface the device was seen on |
| `methods` | The ways the device was found, in the order tried; the table above lists the words |
| `names` | The names the device goes by, each with its `name` and the `source` it came from: `reverse-dns` (the address resolves back to it), `mdns` (the device answered a multicast DNS query with it, RFC 6762), `netbios` (the device's NetBIOS name table, RFC 1002) or `upnp` (the friendly name in the device's UPnP description) |
| `maker`, `model` | What the device's own description states |
| `services` | The service types the device announces on the local network, for example `_ipp._tcp` |
| `workgroup` | The workgroup or domain in the device's NetBIOS name table |

<!-- run on the scripted network, file devices.xml: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- RaadMap 0.1.0-dev scan report, started Wed Dec 16 19:47:35 2026 -->
<nmaprun scanner="raadmap" args="raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5" start="1797410855" startstr="Wed Dec 16 19:47:35 2026" version="0.1.0-dev" xmloutputversion="1.05" xmlns:raad="https://github.com/cortextrace/raadmap/xmlns/1">
  <scaninfo type="connect" protocol="tcp" numservices="0" services=""></scaninfo>
  <verbose level="0"></verbose>
  <debugging level="0"></debugging>
  <host starttime="1797410855" endtime="1797410855">
    <status state="up" reason="echo" reason_ttl="0"></status>
    <address addr="192.0.2.1" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <times srtt="1000" rttvar="0" to="0"></times>
    <raad:hostdetail up="true" latency_ms="1" open="0" closed="0" filtered="0">
      <raad:neighbour hardware_address="00:00:5e:00:53:01" address_kind="universal" vendor="Example Networks" interface="en0">
        <raad:found_by name="echo"></raad:found_by>
        <raad:found_by name="neighbour-table"></raad:found_by>
        <raad:device_name name="gateway.local" source="mdns"></raad:device_name>
      </raad:neighbour>
    </raad:hostdetail>
  </host>
  <host starttime="1797410855" endtime="1797410855">
    <status state="up" reason="neighbour-table" reason_ttl="0"></status>
    <address addr="192.0.2.2" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <raad:hostdetail up="true" open="0" closed="0" filtered="0">
      <raad:neighbour hardware_address="02:00:5e:00:53:2a" address_kind="local" interface="en0">
        <raad:found_by name="neighbour-table"></raad:found_by>
      </raad:neighbour>
    </raad:hostdetail>
  </host>
  <host starttime="1797410855" endtime="1797410855">
    <status state="up" reason="echo" reason_ttl="0"></status>
    <address addr="192.0.2.3" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <times srtt="1000" rttvar="0" to="0"></times>
    <raad:hostdetail up="true" latency_ms="1" open="0" closed="0" filtered="0">
      <raad:neighbour hardware_address="00:00:5e:00:53:03" address_kind="universal" vendor="Example Networks" interface="en0" maker="Example Networks" model="Lab Printer 9" workgroup="LAB">
        <raad:found_by name="echo"></raad:found_by>
        <raad:found_by name="neighbour-table"></raad:found_by>
        <raad:device_name name="lab-printer.local" source="mdns"></raad:device_name>
        <raad:device_name name="LABPRINTER" source="netbios"></raad:device_name>
        <raad:announced_service name="_ipp._tcp"></raad:announced_service>
        <raad:announced_service name="_http._tcp"></raad:announced_service>
      </raad:neighbour>
    </raad:hostdetail>
  </host>
  <host starttime="1797410855" endtime="1797410855">
    <status state="down" reason="no-response" reason_ttl="0"></status>
    <address addr="192.0.2.4" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <raad:hostdetail up="false" open="0" closed="0" filtered="0">
      <raad:neighbour hardware_address="00:00:5e:00:53:04" address_kind="universal" vendor="Example Networks" interface="en0">
        <raad:found_by name="neighbour-cache"></raad:found_by>
      </raad:neighbour>
    </raad:hostdetail>
  </host>
  <host starttime="1797410855" endtime="1797410855">
    <status state="down" reason="no-response" reason_ttl="0"></status>
    <address addr="192.0.2.5" addrtype="ipv4"></address>
    <hostnames></hostnames>
    <raad:hostdetail up="false" open="0" closed="0" filtered="0"></raad:hostdetail>
  </host>
  <runstats>
    <finished time="1797410855" timestr="Wed Dec 16 19:47:35 2026" summary="RaadMap done at Wed Dec 16 19:47:35 2026; 5 addresses (3 up) scanned in 0.07 seconds" elapsed="0.07" exit="success"></finished>
    <hosts up="3" down="2" total="5"></hosts>
    <raad:totals hosts="5" ports="0" open="0" closed="0" filtered="0"></raad:totals>
    <raad:caveat kind="neighbour-table-partial" unread_rows="2" text="At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed over: a device in one of them can be missed. The rest of the table was read."></raad:caveat>
  </runstats>
</nmaprun>
```
<!-- /run -->

<!-- run on the scripted network, file devices.grep: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5 -->
```text
# RaadMap 0.1.0-dev scan started Wed Dec 16 19:47:35 2026 as: raadmap -n --discovery-passes 1 --local-network -oA devices 192.0.2.1-5
Host: 192.0.2.1 ()	Status: Up
Host: 192.0.2.1 ()	Hardware Address: 00:00:5e:00:53:01 (Example Networks)	Found By: echo; neighbour-table
Host: 192.0.2.2 ()	Status: Up
Host: 192.0.2.2 ()	Hardware Address: 02:00:5e:00:53:2a ()	Found By: neighbour-table
Host: 192.0.2.3 ()	Status: Up
Host: 192.0.2.3 ()	Hardware Address: 00:00:5e:00:53:03 (Example Networks)	Found By: echo; neighbour-table
Host: 192.0.2.4 ()	Status: Down
Host: 192.0.2.4 ()	Hardware Address: 00:00:5e:00:53:04 (Example Networks)	Found By: neighbour-cache
Host: 192.0.2.5 ()	Status: Down
# RaadMap done at Wed Dec 16 19:47:35 2026 -- 5 addresses (3 up) scanned in 0.07 seconds
```
<!-- /run -->

**When the neighbour table was not read whole.** Everything above comes
from the table, so a table read in part, or not at all, can cost the report
a device, and nothing about the hosts it does list would show it. The
report therefore says so itself, as a caveat of the run: a closing note of
the text report, a line with `"record":"caveat"` in the JSON lines and a
`raad:caveat` element in the XML document (sections 2, 3 and 4, where the
kinds are listed). The line form, which carries no notes, says nothing of
it (section 5). A report without a caveat was written from a table that was
read whole, or by a run that had no use for the table.

## 7. Where each fact appears

| Fact | Text | JSON lines | XML | Line form |
|---|---|---|---|---|
| Address and given name | `Scan report for` | `ip`, `host`, `name` | `address`, `hostname` type `user` | `Host:` |
| Reverse names | `Reverse names:` | `reverse_names` | `hostname` type `PTR`, `raad:reverse_name` | `Host:`, the first, when you gave no name |
| Answered, latency | `Host is up` | `up`, `latency_ms` | `status`, `times`, `raad:hostdetail` | `Status:`, on the status line |
| Hardware address and its maker | `Hardware address:`, the table of devices | `hardware_address`, `address_kind`, `vendor` in `neighbour` | `raad:neighbour` | `Hardware Address:` |
| How a device was found, and on which interface | `Found by:`, the table of devices | `methods`, `interface` in `neighbour` | `raad:found_by`, `raad:neighbour`; `status` `reason` | `Found By:` |
| What a device says of itself | `Device names:`, `Device:`, `Services announced:`, `Workgroup:` | `names`, `maker`, `model`, `services`, `workgroup` in `neighbour` | `raad:device_name`, `raad:announced_service`, `raad:neighbour` | |
| Ports not listed | `Not shown:` | `open`, `closed`, `filtered` on the host | `extraports`, `raad:hostdetail` | `Ignored State:` |
| Ports never tried | `Not tested:` | The host's counts add up to fewer than the scan's ports | `untested` on `raad:hostdetail` | |
| Port, state, reason | Table; `Reason` | `port`, `protocol`, `state`, `reason` | `port`, `state`, `raad:portdetail` | Values 1 to 3 |
| Service, guess | `SERVICE` column | `service`, `service_guess` | `service` (`name`, `method`, `conf`), `raad:portdetail` | Value 5 |
| Product, version, detail | `VERSION` column | `product`, `version`, `info`, `os` | `service` (`product`, `version`, `extrainfo`, `ostype`) | Value 7 |
| Front server | `Front server` | `via` | `raad:via` | |
| Product identifiers | `Identifiers` | `cpe` | `cpe`, `raad:cpe23` | |
| SSH detail | `SSH` | `ssh` | `raad:ssh` | |
| Web detail | `HTTP` | `http` | `raad:http` | |
| TLS and certificate | `TLS` | `tls` | `service` `tunnel`, `raad:tls` | `ssl\|` before the service |
| Vulnerabilities | `Vulnerabilities` | `vulnerabilities` | `raad:vulnerability` | |
| The product a vulnerability is for | `for` and the product, at the end of its line | `product` in the entry | `product` on `raad:vulnerability` | |
| A vulnerability's scope | `needs` and the module, or `client-side`, on its line; listed under `Needs a module:` or `Client-side:` unless it is known to be exploited | `scope` in the entry | `scope` on `raad:vulnerability` | |
| A condition a known-exploited vulnerability is listed under | `Condition:` under its line | `condition` in the entry | `condition` on `raad:vulnerability` | |
| A known-exploited record the scan ruled out | An entry after `Ruled out:`, with `ruled out because` on its `Condition:` line | An entry of `ruled_out`, with `condition` and `ruled_out_by` | `raad:ruled_out`, with `condition` and `ruled_out_by` | |
| How many such records were ruled out | `N ruled out, known to be exploited` at the end of the `Vulnerabilities` heading and of the totals | `ruled_out_known_exploited` | `ruled_out_known_exploited` on `raad:portdetail`, and its sum on `raad:totals` | |
| How many records were ruled out in all, known to be exploited or not | The closing note `N record(s) ruled out`, for the scan | `ruled_out_total` on each port; add them up for the scan | `ruled_out_total` on `raad:portdetail`, and its sum on `raad:totals` | |
| How many records were left out under a condition the scan left open | The closing note `N record(s) left out`, for the scan | `conditional` on each port; add them up for the scan | `conditional` on `raad:portdetail`, and its sum on `raad:totals` | |
| How many vulnerabilities matched | The number in the `Vulnerabilities` heading, and the `and N more` line under a shortened list | `vulnerabilities_matched`, `vulnerabilities_scoped` | `vulnerabilities_matched`, `vulnerabilities_scoped` on `raad:portdetail` | |
| Unidentified service's answers | `Not identified` | `answers` | `raad:answer` | |
| Evidence, fingerprint | `Evidence`, `Fingerprint` (full detail) | `evidence`, `fingerprint_id` | `raad:evidence`, `raad:portdetail` | |
| Port budget ran out | A `Note:` under the port, which says identification stopped | `stopped_on_budget` | `raad:portdetail` | |
| Operating system | `Operating system:` | `os`, `os_cpe` on the host | `raad:stated_os`, `raad:os_cpe` | `OS:` |
| Totals, elapsed | Last lines | (count the lines) | `runstats`, `raad:totals` | Last line |
| Caveats: what can have left the results incomplete | `Note:` lines among the last, before the other notes | A line with `"record":"caveat"` for each, after the hosts | `raad:caveat` under `runstats` | |
| Other closing notes | `Note:` lines among the last | | | |

## 8. For developers

The formats live in `internal/output`.

| Call | Use |
|---|---|
| `output.WriteReport(w, format, report)` | Write a finished scan in one format. `output.Formats()` lists the names; an unknown name is refused with an error that lists them |
| `output.WriteReportWith(w, format, report, output.TextOptions{...})` | The same with the text report's options chosen; the other formats ignore them. The command line writes every format through this call |
| `output.WriteText(w, report, output.TextOptions{...})` | The text report with a chosen level of detail (`Detail`), reasons (`Reasons`), wrapping column (`Width`, 100 by default), limit on the vulnerabilities listed per port (`MaxVulnerabilities`; a negative number lists all) and limit on the addresses that did not answer listed one by one (`MaxSilentHosts`; a negative number lists all). The zero value is what `WriteReport` uses |
| `output.NewWriter(w)`, then `Write(record)`, `WriteHost(host)` and `WriteCaveat(caveat)` | JSON lines as the scan runs: a line per port as it is found, then a line per host and a line per caveat at the end. Safe to call from several goroutines. The command line streams this way only with `--no-vuln`; otherwise it adds identifiers and vulnerabilities after the scan and writes the lines from the finished report |
| `output.Sorted(list)`, `output.Shorten(list, limit)` | A list of vulnerabilities in reporting order, whole or cut to a limit. The JSON lines and XML writers call `Sorted` on every record they write, and the text report calls `Shorten`, so a record's list need not be in order when it is handed over |
| `output.Sanitise(s)` | The rule of section 1 for one value, exactly as it arrived. Apply it once: applied to its own result, it would double each backslash again |
| `output.Echo(word)`, `output.EchoQuoted(word)` | A word of the command line as a message repeats it, bare or between double quotes: sanitised as section 1 describes and cut to `output.EchoLimit` characters. Every command repeats a typed word through one of the two |
| `output.Printable(s)` | The last check on a whole line, or on text that is sanitised already: what does not print is written out as in section 1 and a backslash is left as it is, so it can be applied any number of times. Every line a command prints on a terminal goes through it |
| `output.XMLNamespace` | The namespace of RaadMap's own XML elements |

A `Report` needs `Records` and `Stats`; the rest is optional and each format
leaves out what it was not given.

- `Caveats` say what can have left the results incomplete;
  `output.NeighbourTablePartial`, `output.NeighbourTableUnread` and
  `output.IPv6SearchTableUnread` build the three there are.
- `Notes` are the other closing notes of the text report, and
  `Report.ClosingNotes()` returns the closing notes in the order the text
  report prints them: the caveats, then `Notes`.
- The state of a record is one of `output.StateOpen`, `output.StateClosed`
  and `output.StateFiltered`, the one place the states are named.
- Without `Stats.HostDetails` the reports group the records by address and
  count what the records show.
- Without `ScannedPorts` the XML leaves `services` and the `ports` of
  `extrareasons` empty.
- `Stats.Ports` is the number of ports tried on each address; a `Host`
  whose `Open`, `Closed` and `Filtered` add up to less is reported as
  having the rest not tested.

Tests: `go test ./internal/output`. The golden files in
`internal/output/testdata` are rendered from two constructed reports:
`full.*` sets every field of every type at least once (a test fails when a
field is added and the fixture does not set it), and `devices.*` is a local
network discovery, which holds the table of devices in every format. After
a deliberate change to a format run

```sh
go test ./internal/output -run Golden -update
```

and read the difference before committing it. Other tests hold this page to
naming every JSON key, every XML element and attribute and every label of
the text report; feed every string of a report with hostile text and check
that no format lets a control character through or lets the text forge a
line, a field, a port or an element; and rebuild every record and host from
the XML document.

The examples on this page are not rendered from a constructed report. They
are runs of the program, held to it by `go test ./cmd/raadmap -run
DocumentedExamples` (see the top of this page).
After a deliberate change to what the program prints, the same command with
`-update` rewrites them from a fresh run; read the difference before
committing it. A line of the report that the prose of this page quotes with
a figure in it must be in the example word for word, which another test
checks.
