# Likely honeypots

A honeypot is a decoy: a host that imitates services so that its owner can
watch who probes it and how. RaadMap weighs what a scan learnt of each host
for the signs of one and, when the signs are strong enough, reports the
host as a **likely honeypot**, with each reason and a confidence. It never
reports a host as a honeypot for certain, because every sign it weighs
could in principle come from a real host, and it says nothing at all about
a host whose signs are too weak.

The assessment needs no option and sends nothing of its own: it reads the
answers the scan already gathered to identify each service. It is in every
format: a `Likely honeypot:` line and its reasons in the text report, the
`honeypot` key of the host's JSON line, `raad:honeypot` in the XML
document, a `Honeypot:` field in the line form and two lines in the host's
section of the HTML report ([OUTPUT.md](OUTPUT.md)).

## The signs

RaadMap weighs two kinds of sign.

**Signatures** are the default answers of known honeypot programs: the
greeting a program sends unless its owner changes it, the digest of the
SSH algorithms its SSH library offers, the computer name its file sharing
service gives, a database version with a suffix no real server sends. They
are entries of the fingerprint database with a honeypot named
([DATABASE.md](DATABASE.md), "Honeypot signatures"); one never identifies
a service, and a port keeps the identification its other entries give.

Every default RaadMap weighs was recorded by running the program: its
published image, pinned by digest, started in its default configuration on
an isolated test network and scanned, or a collection's own recording of
the program running. RaadMap carries no value taken from a honeypot
program's source, configuration or templates, as many of the programs are
under licences that are not permissive; where a collection took a value
from them, the converter leaves it out ([DATABASE.md](DATABASE.md),
"Converted fingerprints").

**Inconsistencies** are things a real host does not do:

| Sign | Weight | What RaadMap looks for |
|---|---|---|
| An SSH release contradicted | 0.45 | An SSH server offers an algorithm the release named in its greeting could not offer: one added after that release, or removed before it |
| No SSH key exchange | 0.3 | An SSH server sends its greeting and then never starts a key exchange |
| Every port open | 0.35 | At least 90 per cent of 50 or more TCP ports tried are open |
| One greeting for unrelated services | 0.3 | Three or more ports send the same greeting, two of them well-known ports registered for different services |
| One protocol on unrelated ports | 0.3 | Five or more well-known ports, registered for as many different services, answer as one other protocol: a web server on the ports of SSH, name service, Kerberos and mail, say |
| Operating systems of two families | 0.3 | The host's services state operating systems of different families, Windows and a Unix, say, or one states a Unix family beside a product that runs on Windows alone, such as a release of Microsoft SQL Server before 2017 |
| A controller beside servers | 0.3 | An industrial-control service answers beside a general-purpose server's (SSH, file sharing, a database, a management controller); a controller's own web page, file transfer and SNMP are not counted, since real controllers serve them |
| A honeypot's default ports | 0.3 | Two or more of the ports RaadMap saw one honeypot program listen on by default are open: Conpot's 2121, 5020, 8800 and 10201, each a service moved from its protocol's registered port (`internal/honeypot/observed_ports.go`); not counted when every port is open, which opens every program's ports alike |
| Uniform timing | 0.1 | Ten or more answers over a network slower than 5 ms all took the same time to within 2 per cent |

## How the signs are combined

Each sign has a weight between 0 and 1, read as the chance that it alone
shows a honeypot. The signs are combined as independent chances: the
chance that none of them shows one is the product of one minus each
weight, and the score is one minus that. A signature matched on several
ports counts once, and one answer that matches several signatures counts
once, by the strongest.

A host is reported when:

- its score is at least 0.5, two or more signs agree, and at least one of
  them is a sign real hosts do not show: a signature or default port that
  weighs 0.5 or more, or an inconsistency of 0.3 or more other than the two
  weak ones; or
- one sign weighs 0.8 or more by itself.

The signs real hosts show too never make a report among themselves: text a
real product also sends (a stock FTP, POP3 or IMAP greeting, the SSH
greeting of a current release, the greeting a Synology NAS sends and a
honeypot copies, a word such as "honeypot" in a greeting, each weighing
below 0.5), operating systems of two families on one address (a router
forwarding to several machines) and even timing (a steady network path).
They add to a report another sign opens.

The confidence is **low** below a score of 0.65, **medium** below 0.85 and
**high** from 0.85.

## Why a real host is not reported

Each weight is set so that the signs one real host can show, even an oddly
configured one, stay below the line:

- a current Linux release whose SSH greeting a honeypot also copies gives
  one weak signature (0.2);
- one SSH server listening on several ports sends one greeting, but the
  ports are not well-known ports registered for different services;
- a web server on its own ports, with one more moved to another service's
  port, is a long way from five unrelated well-known ports;
- a firewall that accepts every connection shows one sign, every port open;
- a Linux host running a Windows-compatible file server can state both
  families, one sign;
- a controller with its own web page and file transfer is not a controller
  beside a server.

None of these alone reaches a report, and a pair of the weak ones does not
reach a score of 0.5. The test suite (`internal/honeypot`) holds each case,
and the lab described below was scanned before every change to a weight.

## What RaadMap was checked against

The weights were checked against four honeypot programs run in containers
on an isolated test network, and against real services, among them an
Active Directory domain controller, scanned side by side. Every honeypot
in its default configuration was reported; no real service was.

Cowrie, Dionaea and Conpot were scanned again once the defaults taken from
the programs' own files were left out, each run from the image
`db/honeypots.yaml` pins by digest and scanned across all 65,535 TCP
ports. Cowrie was reported with high confidence (score 0.89), Dionaea with
high confidence (0.97) and Conpot with medium confidence (0.65). Conpot's
web signs did not count in that scan. Its image serves Modbus on port 5020,
not the registered 502, so the port was not known to be fragile and was
sent the probes written for other protocols as well; a web request, a Redis
or Memcached command, or an MQTT connect sent there spins the whole program
at full processor load and its other services stop answering. Its score
rests on its file transfer greeting and its ports. The Modbus request
itself does no harm: sent alone, Conpot closes the connection and stays
idle. On the registered industrial and printer ports RaadMap sends only the
port's own protocol (see `--probe-fragile-ports`); a device on a port of its
own choosing is recognised only by its number, so keep it out of a scan
with `--exclude-ports`.

## Limits

- A honeypot whose owner changed every default (its greetings, its
  computer names, its ports) shows only the inconsistencies, which may not
  reach a report.
- A program the database has no signatures for is found by its
  inconsistencies alone. RaadMap holds signatures only for the programs it
  has run (Cowrie, Dionaea and Conpot) and for the few values a collection
  recorded from a program running. The defaults the collections give for
  other programs (Heralding, HoneyPy, Elasticpot, Mailoney, Kippo, the
  T-Pot builds and others) came from those programs' own files, so they
  are not carried; such a program is found by its inconsistencies until it
  is run and recorded.
- The assessment reads only what identification asked. A scan that
  identifies nothing (`--identify=false`, or a port list that
  misses the honeypot's ports) has little to weigh.
