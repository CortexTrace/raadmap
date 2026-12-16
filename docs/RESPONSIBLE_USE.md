# Using RaadMap responsibly

RaadMap is a tool for assessing systems you are entitled to assess. This page says what
that means, what RaadMap sends when you run it, what it refuses to do, the safeguards it
has against a slip, and what data it keeps.

**This page is not legal advice.** The law on scanning differs from country to country,
and a contract, a provider's terms or an employer's policy can forbid what the law
allows. If you are unsure whether you may scan something, ask the owner, and ask a
lawyer if the answer matters.

Contents: [The rule](#the-rule) · [Before you scan](#before-you-scan) ·
[What RaadMap sends by default](#what-raadmap-sends-by-default) ·
[What RaadMap never does](#what-raadmap-never-does) ·
[Safeguards on pace and range](#safeguards-on-pace-and-range) ·
[What data RaadMap keeps](#what-data-raadmap-keeps) ·
[What a result means](#what-a-result-means)

## The rule

**Scan only systems you own or are authorised in writing to test.**

- **You own it** means the system is yours to decide about: your own machine, your own
  lab, your own network.
- **Authorised in writing** means the person or organisation entitled to decide has
  agreed, in a form you can show later, and the agreement names what may be scanned (the
  addresses or names), when, and who to contact if something goes wrong. A verbal "go
  ahead" is not enough: it cannot be shown to anyone, and it rarely says what was agreed.
- **Using a system is not owning it.** A server you rent, an address a provider lends
  you, your employer's network and a shared network you are a guest on may each have
  rules of their own. Check them first.

Every example in RaadMap's documentation scans `127.0.0.1`, the machine the command is
run on, for this reason.

Having RaadMap does not give anyone permission to use it on a system. Responsibility
for a scan lies with the person who runs it.

## Before you scan

1. **Have the authorisation to hand**, and check that every target is covered by it.
2. **See what the scan would cover, without sending anything.** `-sL` lists the
   addresses your targets expand to and stops:

   ```sh
   raadmap -sL -iL hosts.txt --exclude 127.0.0.3
   ```

3. **Exclude what must not be touched** with `--exclude`, `--exclude-file` and
   `--exclude-ports`.
4. **Tell the people who watch the network**, if the authorisation asks for it. An
   authorised scan has no need to hide, and a scan nobody expected costs someone an
   evening.
5. **Choose the pace for what you are scanning** (see
   [Safeguards on pace and range](#safeguards-on-pace-and-range)).

## What RaadMap sends by default

With no options, `raadmap <target>` does only what an ordinary client of each service
does when it connects:

- **Ordinary TCP connections.** One to each of four well-known ports to see whether the
  host answers, then one to each of the 1000 most common ports, at no more than 100 new
  connections a second. A port that gave no answer is tried once more. RaadMap builds
  no packets by hand and needs no special privileges.
- **The questions a normal client asks.** For each open port it waits for the service's
  greeting, attempts a TLS handshake, and sends the opening request of the protocol: a
  request for the front page of a web server, the first message a database or a message
  broker expects, and so on. Each probe follows a published specification, which
  [DATABASE.md](DATABASE.md) names beside it.
- **One capability question** to a mail or file transfer server that greets: the
  question the protocol defines for learning what a server supports, followed by the
  protocol's goodbye. `--no-capability-questions` switches this off, for a scan that
  only listens.
- **A reverse name lookup** for each address that answered, through your system's
  resolver. `-n` asks for none.

What every one of these has in common:

- **None offers a credential.** RaadMap sends no password, no key and no other proof
  of identity, and it stops where a service asks for one. Where a protocol makes a
  client give a name before the server will say anything (PostgreSQL's start-up message
  does), RaadMap gives its own name, `raadmap`. A service that is set up to let anyone
  in without proof answers RaadMap as it would answer anyone, and the report says that
  it does.
- **None changes data** on the service.
- **None is built to stress or crash** a service.
- **RaadMap names itself.** Its web requests carry a `User-Agent` that says RaadMap,
  with the address of this project, and it identifies itself by name where a protocol
  asks a client to. A defender who looks at a log can see what connected. (You can set
  another `User-Agent` with `--user-agent`, for example to carry the reference of your
  engagement.)

Two honest limits. First, **a scan is visible**: connections appear in logs, and a mail
server records the capability question. That is as it should be. Second, **ordinary
connections can still upset fragile equipment**. Old embedded devices and some
industrial equipment cope badly with many connections; for those, use the slowest
timing templates, scan fewer ports, and agree the scan with whoever looks after the
equipment.

## What RaadMap never does

- **It never hides a scan.** Every option whose purpose is to keep a scan from being
  seen or traced by the people defending a network is refused, with a message that says
  so. That covers the whole category: disguising where a scan comes from, making it
  appear to come from someone else, altering its packets so that a filter or a monitor
  misreads them, and passing it through machines that belong to third parties. These are
  out of scope and will not be added. The exact spellings refused are listed in
  [REFERENCE.md](REFERENCE.md), "What RaadMap refuses, and why", and the rule is stated
  in [GOVERNANCE.md](../GOVERNANCE.md), "The scope rules".
- **It never scans what you did not name.** It will not pick addresses at random, and a
  redirect to another host is reported but not followed. An address you excluded is
  never connected to, whatever the targets say.
- **It never offers or guesses a credential, and never sends a test payload.** It does
  not try to prove that a vulnerability is present. Vulnerability matching is made from
  the version a service states and sends nothing at all.
- **It never silently does something else.** An option RaadMap does not implement is
  refused, not quietly turned into a different scan, so you always know what was sent in
  your name.
- **It never reports to anyone.** No command sends anything to RaadMap's authors.

## Safeguards on pace and range

These exist to make a slip harmless. None of them replaces the authorisation.

| Safeguard | What it does |
|---|---|
| A gentle default pace | 100 new connections a second, service probes included. It is gentle on purpose: the pace was chosen to be safe for ordinary production equipment |
| A pace that adapts | A scan asked to go faster still starts at 100 a second, climbs only while connections keep being answered, and backs off when more go unanswered than before |
| A ceiling on the rate | 10,000 connections a second at most, whatever is asked for: a guard against a typing slip |
| A limit on the range | RaadMap refuses to start when the targets expand to more than `--max-targets` addresses (65,536 by default), so `/8` typed for `/28` stops with a message. Raising the limit is a deliberate act |
| Exclusions that cannot fail silently | An excluded address is never connected to. A name in an exclusion that cannot be resolved stops the run, because an exclusion that did nothing could let the scan reach a host you meant to protect |
| Connections spread across hosts | One port is tried on every host of a group before the next port, so consecutive connections go to different hosts rather than all to one |
| Time limits | Each port's identification has a time budget, and `--host-timeout` gives up on a host after a time you set and says what was left untested |
| A dry run | `-sL` shows what would be scanned and sends nothing |

**Choosing a pace.** The timing templates run from `-T0` to `-T5`:

| Template | Pace | Meant for |
|---|---|---|
| `-T0` | 1 connection a second | Equipment that a busier scan could upset |
| `-T1` | 5 a second | Fragile hosts and thin links |
| `-T2` | 25 a second | Production systems in working hours |
| `-T3` (the default) | 100 a second | Ordinary use |
| `-T4` | 1,000 a second | A fast and reliable network |
| `-T5` | 5,000 a second, no retries | A local network where speed matters more than certainty |

Go faster only where the owner has agreed to it. [REFERENCE.md](REFERENCE.md), "Timing
and speed", gives every value, and [PERFORMANCE.md](PERFORMANCE.md) says how the pace
adapts.

## What data RaadMap keeps

**RaadMap keeps nothing you did not ask it to write.**

- **Results** go to standard output and to the files you name with the output options.
  There is no history file, no log of past scans and no account.
- **Nothing is sent to RaadMap's authors or to anyone else**, by any command. There is
  no usage reporting.
- **The vulnerability index** is the one thing RaadMap stores on its own initiative,
  and only when you run `raadmap vuln update`. It lives in your user cache directory
  (or the directory you name) and holds public vulnerability data, the same on every
  machine. It holds nothing about your targets.

**Vulnerability matching sends nothing.** The matching step of a scan, `vuln lookup` and
`vuln status` read files on your machine and open no network connection. A scan never
downloads anything. Only `raadmap vuln update` uses the network, and it asks for the
records of every product RaadMap can identify, the same list whatever you have scanned,
so it says nothing about your targets. Like any download it shows your network address
to the three publishers of the data. [VULNERABILITIES.md](VULNERABILITIES.md),
"Privacy", has the detail.

**What does leave your machine during a scan** is the scan itself, to the targets you
named, and the name lookups, to your system's resolver: whoever runs the resolver can see
which names you looked up and which addresses you asked the names of. `-n` skips the
reverse lookups.

**A report is sensitive.** It names addresses, host names, open ports, products and
versions, and the command you ran. It quotes the first part of what each service
answered, which can include whatever that service chose to say, and it describes each
TLS certificate. With an index, it lists the published vulnerabilities that may apply.
Treat a report as you would treat the systems it describes:

- keep it where only the people entitled to see it can read it;
- share it only with those the authorisation names;
- delete it when the work it was made for is over, if the authorisation says so;
- never attach one to a public issue. [SECURITY.md](../SECURITY.md) and the issue
  templates say what to send instead.

## What a result means

- **A product and a version are the service's own claim.** An administrator can change
  a banner, and a proxy can answer for the server behind it.
- **A vulnerability match is a lead, never a finding.** It says that a published record
  covers the version the service stated. A distribution may have fixed the fault
  without changing the version number. Check every lead before you report it, and say
  how you checked.
- **If a result concerns a system that is not yours**, the person to tell is its owner,
  through the channel the authorisation gives. If you find you have scanned something
  outside your authorisation by mistake, stop, keep nothing you were not entitled to
  collect, and tell the owner what happened.
