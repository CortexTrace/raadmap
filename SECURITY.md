# Security policy

This page says how to report a vulnerability in RaadMap itself, what happens after you
do, and how RaadMap protects the person running it from the services it scans.

RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the CortexTrace
team, and is maintained by Hassan A..

## Supported versions

The latest release and the latest commit on the `main` branch are supported: a fix is
made on `main` and ships in the next release.

| Version | Supported |
|---|---|
| 0.1.1, the latest release | Yes |
| 0.1.0 | No. Update to 0.1.1, which fixes security faults found in it |
| Latest commit on `main` | Yes |
| Anything earlier | No. Update to the latest release and check again |

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.** Report it
privately, by either of these:

- **Email:** `info@cortextrace.com`. It is the one address for everything about RaadMap,
  security reports included, so begin the subject with "Security" and the report is
  kept out of ordinary correspondence.
- **GitHub private vulnerability reporting**, once the repository is public: open the
  repository's **Security** tab and choose **Report a vulnerability**. Only you and the
  maintainer can read the report.

No encryption key is published for the address yet. If your report holds something you
do not want to send in plain email, say so in a first message without the detail, and a
channel will be agreed with you.

### What to include

- The version (`raadmap --version`) and the commit you built from, your operating
  system and your Go version.
- The exact command line you ran.
- What happened, and what you expected to happen.
- The smallest way to reproduce it. The best report carries a small stand-in service
  that listens on `127.0.0.1` and sends the answer that causes the fault, or the bytes of
  that answer, so the fault can be reproduced without touching anyone's system.
- What you think an attacker could gain, and what they would need to control (a service
  the victim scans, a name in reverse DNS, a file the victim loads, a download).
- Whether you want to be thanked by name, and under which name.

**Never attach scan results of systems you are not authorised to share.** A report from
RaadMap names hosts, ports, products and versions, and quotes part of what each service
said. Cut a result down to the lines that show the fault, and replace real addresses and
names, before you send it. If the fault only shows against a system that is not yours,
describe it and send no data from that system.

## What happens next

These are targets the maintainer works to, counted in working days from the day your
report arrives.

| Step | Target |
|---|---|
| Acknowledgement that the report arrived | Within 5 working days |
| Assessment: whether it is confirmed, how serious it is, and what is planned | Within 10 working days |
| A confirmed vulnerability | A fix, or a plan to reduce the risk with a date, shared with you before anything is published |
| Public disclosure | Coordinated with you: normally 90 days after your report, or sooner once a fix is available |

You will be told if a report is not accepted as a vulnerability, with the reason. If a
fix needs longer than 90 days, the maintainer will say why and agree a new date with you
rather than let the date pass in silence. If the fault is already being used against
people, a fix or a warning may be published sooner.

A fixed vulnerability is described in [CHANGELOG.md](CHANGELOG.md) and, once the
repository is public, in a GitHub security advisory.

## Thanks, and no rewards

People who report a vulnerability responsibly are thanked by name in the
acknowledgements below, unless they ask not to be. RaadMap pays no cash reward and runs
no bounty programme.

### Acknowledgements

None yet.

## Safe harbour

Research carried out in good faith under this policy is welcome. If you:

- test only RaadMap's own code, on machines you own or are authorised in writing to
  use, against services you run yourself;
- do not read, change or destroy data that is not yours, and do not disturb anyone's
  service;
- report what you find through the channels above and give a reasonable time for a fix
  before you publish;

then the maintainer regards your research as authorised as far as RaadMap is concerned,
will not start or support legal action against you for it, and will say so if a third
party questions it.

This covers research on RaadMap. It cannot authorise you to scan or test systems that
belong to someone else: only their owner can do that. It does not extend to CortexTrace's
websites, products or other services, which are not part of this project.

## Out of scope

- **Misuse of RaadMap against others.** That someone can point RaadMap at a system
  without permission is not a vulnerability in RaadMap. See
  [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).
- **Findings in the services RaadMap scans.** A weakness RaadMap helped you notice in a
  product belongs to that product: report it to its vendor or maintainer.
- **A wrong or missing identification, or a vulnerability match that does not apply.**
  These are ordinary faults or documented limits
  ([docs/VULNERABILITIES.md](docs/VULNERABILITIES.md), "What a version match means").
  Open an ordinary issue.
- **Errors in the public vulnerability data** RaadMap downloads. Report them to the
  publisher of the data.
- **A vulnerability in a dependency or in Go itself** that RaadMap does not make
  reachable. Report it upstream. If RaadMap does make it reachable, it is in scope
  here.

## What counts as a vulnerability in RaadMap

RaadMap reads what untrusted services send it, so the reports that matter most are of
this kind. What a scanned service, a reverse DNS name, a file RaadMap is asked to load
or a download can make RaadMap do:

- put a control character, an escape sequence or a forged line, field or element into a
  report or onto a terminal;
- crash, wait beyond its stated time limits, or use memory or disk without bound;
- connect to an address or a port outside the targets it was given;
- read or write a file other than the ones named on the command line and the
  vulnerability index;
- disclose the NVD API key, or anything about the targets, to a third party.

A fault in the fingerprint collector (`tools/observe`) that lets an observed service
reach beyond its throwaway container, or be reached from beyond `127.0.0.1`, is in scope
as well.

## How RaadMap handles hostile input

Whoever runs a service chooses every byte it sends: its banner, its headers, its page
title, its certificate, the names its address resolves back to. RaadMap treats all of it
as untrusted. This section summarises what the code does; the pages it links to have the
detail.

**Reading is bounded.** RaadMap keeps at most 16 KB of any one answer
(`probe.MaxResponseBytes`) and stops reading when the service goes quiet. Each probe has
a time limit, a service that speaks first is waited for only so long, and identifying
one port has a budget of its own (20 seconds by default, `--port-budget`), so a service
that accepts a connection and says nothing cannot hold a scan up.

**Parsing trusts no length the service states.** The parsers for HTTP
(`internal/probe/httpmsg`) and SSH (`internal/probe/sshmsg`) check every stated length
against the bytes that actually arrived, tolerate an answer cut short, and stop at fixed
limits on the number of header fields, cookies, methods and algorithm names.

**Matching cannot be made to run away.** Fingerprint patterns are Go regular expressions
(RE2 syntax, with no back-references or look-around), which run in time proportional to
the input. The patterns come from the database, never from the service.

**Every reported value is cleaned and bounded.** A product, a version, an operating
system, a title, a header value and every other value taken from an answer passes through
`internal/probe/safetext` before it is stored: control characters, terminal escape
sequences, characters that reorder or hide text and invalid UTF-8 are removed, white
space is folded, and the value is cut to a fixed length (80 characters for a product or
version, 120 for a page title, 200 for a header or the extra information), ending in
`...` when it was cut. An SSH algorithm name that is not visible US-ASCII is dropped.

**Quoted answers are quoted, not passed through.** The `evidence` and `answers` fields
keep at most the first 256 bytes of an answer, with every byte that is not printable
ASCII written as a visible escape, and at most 20 answers for a port.

**Every report format cleans again on the way out.** Nothing but printable characters
leaves RaadMap ([docs/OUTPUT.md, section 1](docs/OUTPUT.md#1-text-from-a-service-is-untrusted)). In the readable report no
control character or escape sequence reaches the terminal and no text from a service can
start a line of its own; the XML is always well formed; in the line form a
service cannot forge a field, a port or a second line; the JSON lines carry the exact
value, escaped.

**A service cannot send RaadMap elsewhere.** A redirect is reported whatever it names,
and followed once, only when it stays on the host, port and scheme being scanned.
RaadMap connects to the targets it was given and nothing else.

**Names from reverse DNS are untrusted too.** Only well-formed host names are kept, at
most eight for an address, and each lookup has a time limit.

**What is not reported.** The `http` block gives each cookie's name and attributes and
never its value, which may be a session secret. (The quoted `evidence` holds the first
bytes of an answer as they were sent, so treat a report as confidential.)

**Certificates are described, not trusted.** RaadMap completes a TLS handshake to
identify a service and does not check the certificate against any authority: it reports
what the certificate says, as text, cleaned like everything else. A version, likewise, is
the service's own claim.

**Downloads are bounded and checked.** `raadmap vuln update` downloads over HTTPS only
(plain HTTP is accepted from the machine itself alone, which is what the tests use),
limits the size of every response and the length of every list, strips control
characters from downloaded text before storing it, and replaces the index in one step. It
sends the NVD API key to the NVD only and refuses a redirect that would carry the key to
another host. The index's checksum is verified every time it is opened
([docs/VULNERABILITIES.md](docs/VULNERABILITIES.md)).

**The tests hold this in place.** `internal/output/hostile_test.go` feeds every string of
a report with hostile text and checks that no format lets a control character through or
lets the text forge a line, a field, a port or an element. Fuzz tests cover the cleaning,
cutting and wrapping that every report shares (`FuzzUntrustedText`) and the command-line
parser (`FuzzParse`).

If you find a way round any of this, that is exactly the report this policy is for.
