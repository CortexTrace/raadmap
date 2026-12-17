# Vulnerability matching

RaadMap can tell you which published vulnerabilities may apply to the
products and versions a scan found. It does this on your own machine, from
a local index you download beforehand. Nothing about a target is sent
anywhere.

Three things to know before you rely on it:

1. **A match is a lead, never a finding.** It is made from the product
   name and version alone. Every match is reported with
   `"match": "version"` and `"confirmed": false`. The one exception is
   weaker still: a record known to be exploited that names no release is
   reported with `"match": "product"`, because no version was compared.
   See [What a version match means](#what-a-version-match-means).
2. **Matching is offline.** A scan never downloads anything. Only
   `raadmap vuln update` uses the network, and it asks for the same list
   of products whatever you have scanned. See [Privacy](#privacy).
3. **The index is only as new as your last update.** New vulnerabilities
   are published every day; `raadmap vuln status` says how old the index
   is.

## Quick start

```sh
# 1. Download the public data (about seven and a half minutes without an API key)
raadmap vuln update

# 2. See what the index holds
raadmap vuln status

# 3. Ask about one product and version
raadmap vuln lookup OpenSSH 9.6p1

# 4. Scan: every product found is now matched against the index
raadmap -p 22,80,443 127.0.0.1
```

A lookup prints the matches known to be exploited first, then the others
by score. The lookups shown on this page are runs against a small index of
invented records, so that a test can hold each one to what the command
prints ([The examples on this page](#the-examples-on-this-page)). Their
identifiers are in the made-up range `CVE-2099-...` and their figures are
not those of the real product:

<!-- run: raadmap vuln lookup OpenSSH 9.6p1 -->
```text
OpenSSH 9.6p1
  cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*
  index built 2099-01-02 12:00:00 UTC

CVE-2099-0101  critical 9.8  known exploited  likelihood 94.2%  published 2099-01-02
    Invented example: sshd runs code for a remote client before it signs in.
CVE-2099-0102  high 8.1  known exploited  likelihood 61.0%  published 2099-06-07
    Condition: applies only on Alpine, which was not named.
    Invented example: sshd skips a check when it is built against one C library.
CVE-2099-0103  high 7.5  known exploited  likelihood 87.0%  published 2099-07-08
    Condition: applies only on Windows, which was not named.
    Invented example: sshd follows a crafted path on one operating system.
CVE-2099-0104  medium 5.9  likelihood 1.2%  published 2099-02-03
    Invented example: sshd accepts a weakened handshake.
CVE-2099-0107  low 3.7  likelihood under 0.1%  published 2099-03-04
    Invented example: sshd writes a long name to its log in full.

Client-side: the published description of each names only client programs of the product and none of its server, so it concerns the people who run those programs, not this service.
CVE-2099-0105  critical 9.9  likelihood 0.4%  published 2099-04-05  client-side
    Invented example: scp trusts a file name that the other side sends.
CVE-2099-0108  medium 4.3  likelihood 0.1%  published 2099-08-09  client-side
    Invented example: ssh-keyscan prints a key that it could not check.

7 matched.
Of those matched: 5 may apply to a server of this product; 2 client-side or needing a module, by their own description.
Listed with a condition: 2 known to be exploited, each published under a condition that was not named; its line says which.
Left out: 1 published as applying only to one edition or build of the product, only together with another product such as one operating system, or with no release named; none of them is known to be exploited. Name the edition with -edition, or the system with -os, to match those for it.

Matches are made from the product and version alone and are not confirmed: a distribution may have patched a fault without changing the version.
```
<!-- /run -->

Three things in it are worth a look before you read on:

- **The matches known to be exploited lead the list.** Two of the three
  are published under a condition nobody named (only on Alpine, only on
  Windows). A record known to be exploited is never absent from an answer,
  so each is listed, with the condition on a line of its own
  ([Records published under a condition](#records-published-under-a-condition)).
- **The match scored highest is not first.** Its own description names
  only a client program, so it is listed with the other client-side match
  under `Client-side:`, after the matches that may apply to a server
  ([Scope](#scope)).
- **The closing lines count what the list does not show:** here one record
  left out because of a condition, with the statement that it is not known
  to be exploited.

## Matching after a scan

A scan matches by itself; there is nothing to switch on.

- **Every product gets its identifiers.** When the scan ends, each port is
  given the product identifiers (`cpe`) of everything it names that is in
  RaadMap's table: its product, the front server when one answered before
  the application behind it (nginx in front of Jenkins, say), and the
  operating system the service itself states. Each host is given the
  identifiers of the operating systems its services state (`os_cpe`). This
  needs no index.
- **With an index, versions are matched.** Each product that stated a
  version is looked up in the local index, and the matches are listed under
  its port in the readable report, the JSON lines, the XML and the HTML
  report. The line form carries no vulnerabilities. A front server that
  stated its version is matched as well, and on such a port every match
  says which product it is for (`product`). The index is the one in the
  directory named by `RAADMAP_VULN_DIR`, or else in your user cache
  directory ([Where the index lives](#where-the-index-lives)).
- **A match known to be exploited is listed first and never left out.** It
  leads the list in the readable report, the JSON lines, the XML and the
  HTML report, whatever its scope, and no limit removes it. When its record is published
  under a condition the scan neither established nor ruled out (only on one
  operating system, say), it is listed all the same, with the condition on
  a line of its own
  ([Records published under a condition](#records-published-under-a-condition)).
- **A record known to be exploited is never absent, even when the scan
  ruled it out.** A record published for Windows only is ruled out on an
  address whose services state a Linux distribution. It is then not a match
  and no count of matches holds it. When it is known to be exploited it is
  still listed, in a separate list under its port, after the matches, in
  the readable report, the JSON lines, the XML and the HTML report, with its condition and
  with what ruled it out, down to the port that stated the system. In the
  example report of [OUTPUT.md](OUTPUT.md) that reads `Condition: applies
  only on Windows; ruled out because port 20022 of this address states
  Ubuntu.` It
  has a count of its own, which closes the heading of its port:
  `Vulnerabilities (4 matched: 3 may apply to this service; 1 client-side or
  needing a module; 1 ruled out, known to be exploited)`. One address can
  stand in front of more than one machine, so the ruling is shown for you to
  check
  ([Records the scan ruled out](#records-the-scan-ruled-out)).
- **A match that is not about the service is listed last.** When a match's
  own published description names only client programs of the product, or
  an optional module the server may not load, it carries a `scope` and
  comes after the others, unless it is known to be exploited
  ([Scope](#scope)).
- **A port lists at most 50 matches, and `--vuln-limit` changes that.**
  `--vuln-limit N` sets another limit and `--vuln-limit 0` lists every
  match. A limit keeps every match known to be exploited, then the highest
  scores whatever their scope. The readable report, the JSON lines and the
  XML each say how many matched in all
  ([What is reported](#what-is-reported)).
- **With no index, the report says so** in one closing line:
  `Note: Vulnerabilities were not matched: no local index. Build one with
  "raadmap vuln update".` The scan itself is unaffected.
- **The report closes with what you need to judge the matches**, each as a
  `Note:` line: an index more than seven days old; products found that the
  index was not built for; how many matches known to be exploited are
  listed under a condition the scan did not establish; how many records
  were left out because of such a condition, with the statement that none
  of them is known to be exploited; how many were ruled out by the
  operating system the address's services state, how many of those are
  known to be exploited, and that each of those is listed under its port;
  how many matches the limit for one port left out,
  how many of those are client-side or need a module, and the option that
  changes the limit; and the notices the sources ask for
  ([Sources and notices](#sources-and-notices)).
- **`--no-vuln` switches all of it off.** No identifier and no
  vulnerability is added. JSON lines are then written port by port while
  the scan runs; with matching on they are written when the scan ends, so
  that every line carries its identifiers and vulnerabilities.

The step reads three things, all on your machine: the product table and
the table of each product's parts built into the program (or the `cpe.yaml`
and `components.yaml` of a database directory given with `--db`; a
directory that lacks either uses the built-in one) and the index. It opens
no network connection.

## The commands

`raadmap vuln help` lists them:

<!-- run to "  lookup ": raadmap vuln help -->
```text
Usage: raadmap vuln <command> [flags]

Commands:
  update   Download the public vulnerability data into the local index.
  status   Show when the index was built, from what, and what it covers.
  lookup   List the published vulnerabilities for a product and version.
```
<!-- /run -->

The help goes on to say where the index lives
([Where the index lives](#where-the-index-lives)), and `raadmap vuln
<command> -h` prints one command's flags.

Results go to standard output; progress, notices and errors go to standard
error. The exit status is `0` when the command did what was asked, `1` when
it could not finish (or when `status` finds no index), and `2` for a mistake
on the command line. A flag or argument RaadMap does not know is refused
with a message; it is never ignored.

### `vuln update`

| Flag | Meaning |
|---|---|
| `-dir <path>` | Index directory (see [Where the index lives](#where-the-index-lives)) |
| `-db <path>` | Read the product identifier table (`cpe.yaml`) from this database directory instead of the built-in one |
| `-force` | Update even if the index is less than two hours old, and start afresh instead of continuing an interrupted update |
| `-no-kev` | Leave out the catalogue of known exploited vulnerabilities |
| `-no-epss` | Leave out the exploitation probability scores |
| `-q` | Print no progress and no notices |

An update needs no special privileges and is run as yourself. Run as root through
`sudo` it is refused, because it would leave files owned by root in your own folders.

What an update does:

- **It asks the US National Vulnerability Database (NVD) for the records of
  every product RaadMap can identify**, one product identifier at a time
  (58 identifiers today), then downloads the CISA catalogue of known
  exploited vulnerabilities and the daily EPSS scores file, one request
  each.
- **It keeps to the request limits the NVD publishes.** Without an API key
  it waits six seconds after each answer before the next request; with a
  key, two seconds. A refused request (the NVD answers 403 or 429 when
  requests arrive too fast) is tried again after the 30-second window has
  passed, and each refusal adds a second to the pause for the rest of the
  update, so it slows down rather than run into the same limit again. A
  failure that may pass (a network error, a busy server, a download cut
  short) is tried up to five times with growing waits.
- **It does nothing if the index is less than two hours old**, because the
  NVD asks for no more than one automated refresh every two hours. `-force`
  overrides this.
- **It can be interrupted.** Press Ctrl-C, or lose the network, and the
  update stops. What it had finished stays in a `staging` folder, and the
  next `raadmap vuln update` continues from there instead of starting
  again. Finished parts older than 24 hours are thrown away, so an index is
  never assembled from records fetched days apart.
- **It replaces the index in one step.** The new index is written beside
  the old one and switched in with a single rename, after every part has
  arrived and been checked. A failed or interrupted update leaves the index
  you had exactly as it was. A scan or lookup running at that moment reads
  either the old index or the new one, never a mixture.
- **It bounds everything it reads.** Each response has a size limit, each
  list a length limit, and text from the sources is stripped of control
  characters before it is stored, so a wrong or hostile server cannot fill
  the disk or put terminal escape sequences into a report.
- **Only one update runs at a time** in a directory. A second one stops
  with a message naming the lock file. If an update was killed outright and
  left its lock behind, delete the file it names (or wait six hours, after
  which the lock is taken over).

An API key is optional. The NVD gives one free of charge at
<https://nvd.nist.gov/developers/request-an-api-key>. Put it in the
`NVD_API_KEY` environment variable:

```sh
NVD_API_KEY=your-key raadmap vuln update
```

RaadMap sends the key to the NVD only, in a request header, never follows
a redirect to another host while carrying it, and never prints it, logs it
or writes it to disk.

What to expect, as of December 2026: without a key, an update for the 58
product identifiers of the built-in table takes about seven and a half
minutes, nearly all of it the pauses the NVD asks for. It downloads about
45 MB (most of it NVD answers, about 2 MB for the catalogue and 3 MB for the
scores) and leaves an index of 2 to 3 MB. The figures grow with the data.

### `vuln status`

| Flag | Meaning |
|---|---|
| `-dir <path>` | Index directory |
| `-json` | Print the status as JSON |

It reads the index directory only and uses no network. It shows when the
index was built, each source with its own statement of version or date,
how many products and records the index covers, whether it is more than
seven days old, and whether an interrupted update is waiting to be
continued.

### `vuln lookup`

```synopsis
raadmap vuln lookup [flags] <product> <version>
raadmap vuln lookup [flags] -cpe <CPE 2.3 name> [version]
```

| Flag | Meaning |
|---|---|
| `-dir <path>` | Index directory |
| `-db <path>` | Read the product identifier table from this database directory, and the table of each product's parts (`components.yaml`) when the directory has one |
| `-cpe <name>` | Look up this CPE 2.3 name instead of a product name |
| `-os <name>` | The operating system the product runs on, as RaadMap reports it (for example `Debian`). Records published for that system only are then matched, and records published only for a system of another family are ruled out. One of those that is known to be exploited is still listed, apart from the matches |
| `-edition <words>` | The edition or build of the product, as vulnerability records spell it (for example `enterprise`); comma-separated for several. Records published for it only are then matched |
| `-limit <n>` | Most vulnerabilities to list (default 50); `0` for all. Every match known to be exploited is listed whatever the limit, so the list can be longer; the rest of the room goes to the highest scores |
| `-json` | Print the result as JSON |

Name the product exactly as a scan reports it. A name of several words
needs no quoting: the last argument is the version.

```sh
raadmap vuln lookup Apache httpd 2.4.49
raadmap vuln lookup -os Debian OpenSSH 9.6p1
raadmap vuln lookup -edition enterprise Grafana 10.4.0
raadmap vuln lookup -cpe cpe:2.3:a:openbsd:openssh 9.6p1
raadmap vuln lookup -cpe cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*
raadmap vuln lookup -json -limit 0 nginx 1.27.5
```

A lookup uses no network.

The list is in the order a scan uses ([What is reported](#what-is-reported)).
When `-limit` leaves matches out, the closing lines say how many, how many
of those are client-side or need a module, and that none of them is known
to be exploited. The same lookup as in the quick start, with a limit of
two, lists three, because all three are known to be exploited, and closes:

<!-- run from "matched.": raadmap vuln lookup -limit 2 OpenSSH 9.6p1 -->
```text
7 matched. Listed: 3, those known to be exploited first. Not listed: 4, 2 of them client-side or needing a module; none of them is known to be exploited. Use -limit 0 for all.
Of those matched: 5 may apply to a server of this product; 2 client-side or needing a module, by their own description.
Listed with a condition: 2 known to be exploited, each published under a condition that was not named; its line says which.
Left out: 1 published as applying only to one edition or build of the product, only together with another product such as one operating system, or with no release named; none of them is known to be exploited. Name the edition with -edition, or the system with -os, to match those for it.

Matches are made from the product and version alone and are not confirmed: a distribution may have patched a fault without changing the version.
```
<!-- /run -->

Naming the system changes what becomes of the records published for one
system only. With `-os Debian`, the record for Windows is ruled out: it is
no longer a match, and because it is known to be exploited it is listed
after the matches under `Ruled out:`, with what ruled it out. The record
for Alpine stays a match with its condition, because one Linux
distribution does not rule out another
([Records published under a condition](#records-published-under-a-condition)):

<!-- run: raadmap vuln lookup -os Debian OpenSSH 9.6p1 -->
```text
OpenSSH 9.6p1
  cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*
  index built 2099-01-02 12:00:00 UTC

CVE-2099-0101  critical 9.8  known exploited  likelihood 94.2%  published 2099-01-02
    Invented example: sshd runs code for a remote client before it signs in.
CVE-2099-0102  high 8.1  known exploited  likelihood 61.0%  published 2099-06-07
    Condition: applies only on Alpine, which was not named.
    Invented example: sshd skips a check when it is built against one C library.
CVE-2099-0104  medium 5.9  likelihood 1.2%  published 2099-02-03
    Invented example: sshd accepts a weakened handshake.
CVE-2099-0107  low 3.7  likelihood under 0.1%  published 2099-03-04
    Invented example: sshd writes a long name to its log in full.

Client-side: the published description of each names only client programs of the product and none of its server, so it concerns the people who run those programs, not this service.
CVE-2099-0105  critical 9.9  likelihood 0.4%  published 2099-04-05  client-side
    Invented example: scp trusts a file name that the other side sends.
CVE-2099-0108  medium 4.3  likelihood 0.1%  published 2099-08-09  client-side
    Invented example: ssh-keyscan prints a key that it could not check.

Ruled out: each entry below is known to be exploited, and its record is published under a condition that was ruled out. It is not counted among the matches. Its Condition line says what ruled it out, so that the ruling can be checked.
CVE-2099-0103  high 7.5  known exploited  likelihood 87.0%  published 2099-07-08
    Condition: applies only on Windows; ruled out because -os names Debian.
    Invented example: sshd follows a crafted path on one operating system.

6 matched.
Of those matched: 4 may apply to a server of this product; 2 client-side or needing a module, by their own description.
Listed with a condition: 1 known to be exploited, each published under a condition that was not named; its line says which.
Ruled out: 2 published only for an operating system of another family than the one named with -os; 1 of them known to be exploited, listed above after "Ruled out:" and counted with no match.

Matches are made from the product and version alone and are not confirmed: a distribution may have patched a fault without changing the version.
```
<!-- /run -->

The closing lines appear only when they have something to say: `Listed
with a condition` for the matches known to be exploited that are listed
under a condition nobody named; `Left out` for the records left out
because of such a condition, none of them known to be exploited; `Ruled
out` for the records ruled out by the system named with `-os`, with how
many of them are known to be exploited. Each of those is in the list
under `Ruled out:` and in no count of matches. `-limit` never shortens
that list.

**The keys of `-json`.** The result is one JSON object. Like the JSON lines of a
scan, it is safe to show on a terminal: every character that does not print is
written as a `\uXXXX` escape, and a JSON reader gets back the exact text. The same
holds for `vuln status -json`.

| Key | Meaning |
|---|---|
| `product` | The product name as given. Absent for a lookup by `-cpe` |
| `version` | The version looked up |
| `cpe` | The CPE 2.3 names that were looked up: every identifier vulnerability records for the product are filed under |
| `editions` | The edition and build words taken as true of the product: the table's, then any given with `-edition`. Absent when there are none |
| `covered` | `false` when the index was not built for the product, so nothing was looked up and an empty list does not mean "none" |
| `total` | How many vulnerabilities matched, listed or not. It counts each record known to be exploited that is listed under a condition nobody named. It counts no record that was ruled out |
| `conditional` | How many more records were left out because they are published for one edition or build, or only together with another product, that was neither named nor ruled out, or because they name no release. None of them is known to be exploited |
| `ruled_out_total` | How many more records were ruled out: they are published only for an operating system of another family than the one named with `-os`. None of them is a match |
| `ruled_out_known_exploited` | How many of `ruled_out_total` are known to be exploited. All of them are in `ruled_out` |
| `ruled_out` | The records ruled out that are known to be exploited, the highest score first, each with the fields of [Records the scan ruled out](#records-the-scan-ruled-out): its `condition`, and in `ruled_out_by` what ruled it out (`-os names Debian`). `-limit` does not shorten the list. An empty list when there is none |
| `scoped` | How many of `total` carry a `scope` |
| `known_exploited` | How many of `total` are known to be exploited. All of them are in `vulnerabilities`. A record that was ruled out is not among them; `ruled_out_known_exploited` counts those |
| `vulnerabilities` | The matches listed, in reporting order, each with the fields of [What is reported](#what-is-reported). Fewer than `total` when `-limit` left some out |
| `index_built` | When the index was built, in UTC |

### Where the index lives

In this order: the directory given with `-dir`; the directory named by the
`RAADMAP_VULN_DIR` environment variable; a folder in your user cache
directory (`~/.cache/raadmap/vuln` on Linux, `~/Library/Caches/raadmap/vuln`
on macOS, `%LocalAppData%\raadmap\vuln` on Windows). The index is
downloaded data that can always be fetched again, which is what a cache
directory is for.

The directory holds:

| Path | What it is |
|---|---|
| `CURRENT` | The name of the live generation folder |
| `gen-<time>/index.json` | The records |
| `gen-<time>/manifest.json` | When it was built, from what, what it covers, and a checksum of `index.json` |
| `staging/` | The finished parts of an update in progress or interrupted |
| `update.lock` | Present while an update runs |

**A machine with no internet access.** Run `raadmap vuln update` on a
machine that has access, then copy the whole index directory to the other
machine and point `-dir` or `RAADMAP_VULN_DIR` at it. The checksum in the
manifest is verified every time the index is opened, so a damaged or
half-copied index is refused with a message rather than used.

## What is reported

Each matched vulnerability carries:

| Field | Meaning |
|---|---|
| `id` | The public identifier, for example `CVE-2024-6387` |
| `severity` | The published band: `critical`, `high`, `medium` or `low` |
| `score` | The published base score, 0 to 10 (the primary source's score, in the newest scoring version it gave) |
| `known_exploited` | `true` when the vulnerability is in the CISA catalogue of vulnerabilities known to be exploited |
| `likelihood` | The EPSS score: the published probability, 0 to 1, of exploitation in the next 30 days |
| `match` | How the match was made. `version`: from the product and version. `product`: from the product alone, for a record known to be exploited that names no release, so that no version was compared; its `condition` says so ([What a product match means](#what-a-product-match-means)) |
| `confirmed` | Always `false`: nothing was tested |
| `published` | The publication date |
| `summary` | The first sentence of the published description, shortened by RaadMap to at most 240 characters. For the full record, look the identifier up at <https://nvd.nist.gov/> |
| `product` | The product the match is for, on a port that names more than one: the application or the server in front of it. Absent when the port names one product |
| `scope` | `client` or `module:<name>` when the published description places the fault outside the service itself; absent otherwise. See [Scope](#scope) |
| `condition` | A condition the record is published under that was neither established nor ruled out, in RaadMap's words, for example `applies only on Alpine, which this scan did not establish`. Present only on a match known to be exploited; absent otherwise. See [Records published under a condition](#records-published-under-a-condition) |

The list has one order, in the readable report, the JSON lines, the XML, the
HTML report and `vuln lookup`:

1. every match **known to be exploited**, whatever its scope;
2. the matches with no scope: what may apply to the service itself;
3. the scoped matches ([Scope](#scope)): those that need a module, then the
   client-side ones.

Within each: the highest score, then the highest likelihood, then the most
recently published.

A port lists at most 50 matches unless the scan was given another limit
with `--vuln-limit N`; `--vuln-limit 0` lists every match. What a limit
keeps is decided in this order:

1. every match **known to be exploited**: a port with more of those than
   the limit lists them all;
2. then the highest scores, whatever the scope, so a scoped match scored
   9.8 is never left out while an unscoped one scored 5.9 is kept;
3. of two matches with the same score, the one with no scope.

What is kept is then listed in the order above. A match that is not known
to be exploited can be left out, and nothing hides that:

| Where | What says so |
|---|---|
| Every port, in the JSON lines and the XML | `vulnerabilities_matched`: how many matched in all. More than the entries listed means the list was cut. `vulnerabilities_scoped`: how many of them carry a scope |
| The readable report | The heading counts every match. The line under a shortened list says how many are not shown, how many of those are client-side or need a module, that none of them is known to be exploited, and where to read them |
| The HTML report | The heading counts every match. The line under a list the limit cut says how many it left out, how many of those are client-side or need a module, that none of them is known to be exploited, and the option that lists every one |
| The scan's closing notes | How many matches the limit left out of the readable report, the JSON lines, the XML and the HTML report, how many of those are client-side or need a module, and the option that changes the limit |

`raadmap vuln lookup -limit 0 <product> <version>` lists every match for
a product.

### Records the scan ruled out

A record whose condition the scan **ruled out** is not a match: it is not in
the list above, and none of the counts above holds it. When such a record
is **known to be exploited** it is never absent all the same. It is listed
apart, under its port, directly under the matches, and no limit shortens
that list:

| Where | What shows it |
|---|---|
| The readable report | The entries after the line that begins `Ruled out:`, which stands directly under the port's list of matches and before the closing line about version matches, each with a `Condition:` line that gives the condition and, after `ruled out because`, what ruled it out. The port's heading ends with their count, as in `Vulnerabilities (4 matched: 3 may apply to this service; 1 client-side or needing a module; 1 ruled out, known to be exploited)` in the example report of [OUTPUT.md](OUTPUT.md), and so does the scan's line of totals |
| The JSON lines | `ruled_out` on the port: one entry for each such record. `ruled_out_known_exploited`: how many there are. `ruled_out_total`: how many records were ruled out for the port in all, these among them |
| The XML | One `raad:ruled_out` element for each, after the port's `raad:vulnerability` elements, and `ruled_out_known_exploited` and `ruled_out_total` on `raad:portdetail`. `raad:totals` under `runstats` gives the sums of both over the scan |
| `vuln lookup` | The entries after `Ruled out:`; with `-json`, the list `ruled_out` and the count `ruled_out_known_exploited` |
| The scan's closing notes | How many records were ruled out in all, how many of them are known to be exploited, and that each of those is listed under its port. The two numbers are the sums of `ruled_out_total` and `ruled_out_known_exploited` over the ports |

Each entry carries:

| Field | Meaning |
|---|---|
| `id`, `severity`, `score`, `likelihood`, `published`, `summary`, `product`, `scope` | As in a match |
| `known_exploited` | Always `true`: only a record known to be exploited is listed once it is ruled out |
| `condition` | The condition the record is published under, in RaadMap's words: `applies only on Windows` |
| `ruled_out_by` | What ruled the condition out, and who stated it ([How a ruling reads](#how-a-ruling-reads)) |

It has no `match` and no `confirmed`, because it is not a match. A record
that was ruled out and is **not** known to be exploited is listed nowhere;
it is counted, in the closing notes of the readable report and in
`ruled_out_total` on its port in the JSON lines and the XML.

A record is also given its **product identifiers** (`cpe`): the CPE 2.3
names of the product and version, for example
`cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*`, then those of the front
server when the port has one, then that of the operating system the service
itself states, for example `cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*`.
These come from the table alone, so they are filled in even when no index
has been downloaded. A host is given the identifiers of the operating
systems its services state (`os_cpe`), from the same table.

## How matching works

1. **The product name becomes product identifiers.** `db/cpe.yaml` maps
   every product name the fingerprint database reports to the vendor and
   product spelling the Official CPE Dictionary of the NVD uses.
   Vulnerability records are filed under those spellings. Some products are
   filed under more than one (nginx is under `f5:nginx`,
   `f5:nginx_open_source` and, in two old records, `nginx:nginx`); every
   spelling is searched and each vulnerability is listed once.
2. **The version is compared with each record's affected releases.** A
   record states them in one of three ways, all of which are applied:
   - a **range**, with a start and an end that each either include or
     exclude their bound (for example "from 8.5 up to but not including
     9.8");
   - **one named release** (for example 2.4.49);
   - **every release**.
3. **Conditions are honoured.** Some records apply only to one edition or
   build, only together with another product, or name no release at all.
   See [Records published under a condition](#records-published-under-a-condition).

### Comparing versions

Versions are compared as people read them, not as text:

| Version | Read as |
|---|---|
| `2.4.69` | The numbers 2, 4, 69 |
| `10.11.20` | 10, 11, 20, so it is later than `10.9.1` |
| `1.27.5` | Later than `1.27` (a missing number counts as zero, so `2.4` equals `2.4.0`) |
| `9.6p1` | The numbers 9, 6 and the patch level `p1`, which is later than plain `9.6` and earlier than `9.6p2` |
| `2.0.0rc1`, `2.0.0-beta.2` | Builds made before `2.0.0`, so they are earlier than it |
| `v1.12.0` | The same as `1.12.0` |
| `8.0.46-0ubuntu0.22.04.1` | The numbers 8, 0, 46 followed by a package revision |

One rule deserves a note. When a published range gives a bound with numbers
only, such as "before 9.8", the bound stands for that whole release, patch
levels included: `9.8p1` is not "before 9.8". This is how the publishers of
such ranges mean them (the fix for a fault "before 9.8" shipped in 9.8p1).

A version that does not start with a number matches no range. A bound that
cannot be read as a version makes its statement match nothing, because
guessing could report a fault that is not there.

### Records published under a condition

Some records do not apply to every installation of a product. A record can
be published:

- **for one edition or build only**: the enterprise edition, one hardware
  platform, or a plug-in for another program that happens to be filed under
  the same vendor and product name;
- **only together with another product**: most often a fault in the
  product as built for one operating system;
- **with no release named**: the publisher names the product and does not
  say which of its releases are affected, so no version can be held against
  the record.

Applying such a record to every installation would report faults the
installed software does not have. Leaving it out without a word would hide
a fault it may have. RaadMap therefore does one of five things with it,
and says which.

| The condition is | The record is | What happens to it |
|---|---|---|
| **Established** | Any | It is listed like any other match |
| **Ruled out** | Known to be exploited | It is not a match and is counted with none. It is **listed apart**, after the matches, with its condition and what ruled it out: `Condition: applies only on Windows; ruled out because port 20022 of this address states Ubuntu.` It has its own count ([Records the scan ruled out](#records-the-scan-ruled-out)) |
| **Ruled out** | Not known to be exploited | It is not listed. It is counted among the records ruled out: `ruled_out_total` |
| **Neither** | Known to be exploited | It is **listed** as a match, counted as known exploited, and carries the condition on a line of its own: `Condition: applies only on Alpine, which this scan did not establish.` |
| **Neither** | Not known to be exploited | It is left out and counted: `conditional`. Every such count says that none of the records it counts is known to be exploited |

So a record known to be exploited is never absent from the readable
report, the JSON lines, the XML or a lookup, whatever became of its
condition. Left open, it is a match with its condition stated. Ruled out,
it is listed apart with the ruling, where a reader who knows better than
the scan can overrule it.

**Where the counts are.** The records that are not listed are counted, and
every format gives the same numbers:

| Count | The readable report | The JSON lines | The XML | `vuln lookup -json` |
|---|---|---|---|---|
| Left out, the condition neither established nor ruled out | The closing note `N record(s) left out`, for the scan | `conditional` on each port | `conditional` on `raad:portdetail`, and the scan's sum on `raad:totals` | `conditional` |
| Ruled out, known to be exploited or not | The closing note `N record(s) ruled out`, for the scan | `ruled_out_total` on each port | `ruled_out_total` on `raad:portdetail`, and the scan's sum on `raad:totals` | `ruled_out_total` |
| Of those ruled out, known to be exploited (each is listed) | `M of them known to be exploited` in the same note, and `M ruled out, known to be exploited` in the headings and the totals | `ruled_out_known_exploited` on each port | `ruled_out_known_exploited` on `raad:portdetail`, and the scan's sum on `raad:totals` | `ruled_out_known_exploited` |

The JSON lines have no line for the scan as a whole, so a scan's number is
the sum over its port lines. A count that is zero is left off a port's line
and off the XML; `vuln lookup -json` always writes all three.

**When a condition is established.**

- An edition or build is established when `db/cpe.yaml` says so for the
  product (Express is always "for Node.js"; a Neo4j server states
  `community` or `enterprise` in its own answer), or you name it with
  `-edition`.
- When no edition is known, a record that covers the version under two or
  more different editions (for example once for community and once for
  enterprise) is listed like any other match, because it applies whichever
  edition this is.
- Another product is established when it is known to be present: another
  port on the same address states that operating system (an Apache `Server`
  header naming Debian, the distribution an SSH server names), or you name
  it with `-os`.
- A missing release cannot be established: no version can be compared with
  a record that names none.

**When a condition is ruled out.** Only an operating system can rule a
record out, and only a system of another family:

- The record must be published for operating systems only, each of them a
  system `db/cpe.yaml` has a row for.
- The address's own services (or `-os`) must state a system the table has a
  row for. What **any port** of the address states counts, not only the
  port the record is matched for: an SSH server on port 22 that names
  Debian rules out a Windows-only record of the web application on port
  8080.
- None of the systems the record is published for may be of the same
  family as a stated one. Every Linux distribution, and the Linux kernel
  they share, is one family; each BSD, Solaris and Windows is a family of
  its own (`family` in `db/cpe.yaml`).

A host whose services state Debian therefore rules out a record published
for Windows only. It does **not** rule out a record published for Alpine
only: one distribution is often built from another and shares its faults,
and a wrong ruling would hide a record. Such a record stays open, so when
it is known to be exploited it is listed with its condition. An edition or
build is never ruled out, because the words records use for editions,
target software and hardware do not exclude one another. A system the table
has no row for is never ruled out either.

A ruling can still be wrong: one address can stand in front of more than
one machine (a load balancer, a port forwarded to another host), and then
what port 22 states says nothing about port 8080. That is why a record
known to be exploited is listed even when it is ruled out, and why its
line names the port the ruling rests on.

#### How a ruling reads

The words after `ruled out because` (`ruled_out_by`) name every system the
ruling rests on and who stated each:

| Words | Who stated the system |
|---|---|
| `port 22 of this address states Debian` | Another port of the same address. The system is named as that port stated it |
| `port 80 of this address states Win64 (Windows)` | The same, where the service stated its system under a word of its own: a web server on Windows says `Win64`. The name a condition gives that system follows in brackets, so the ruling can be held against a condition such as `applies only on Alpine` without knowing the server's word |
| `the service on this port states Debian` | The service on the port the record is listed under |
| `the service on this port states Linux and port 22 of this address states Debian` | Several ports. The port itself comes first, then the others by number; beyond four the rest are counted |
| `-os names Debian` | You did, with `vuln lookup -os` |

The condition before it is worded as in the table below, without the
closing words about who did not establish it: `applies only on Windows`,
or, for a record with no release named, `applies only on Ubuntu or Debian;
the record names no release of the product, so the version was not
compared`.

**How a condition reads.** The line is RaadMap's own wording, built from
the record's statements:

| Line | The record is published |
|---|---|
| `applies only on Alpine, which this scan did not establish` | For one operating system. The name is the one a scan reports and `-os` takes |
| `applies only on Ubuntu or Debian, which this scan did not establish` | For any one of several systems |
| `applies only on o:example:rare_system, which this scan did not establish` | For a system `db/cpe.yaml` has no row for; it is given by its identifier |
| `applies only together with a:example:library, which this scan did not establish` | Together with a product that is not an operating system, given by its identifier |
| `applies only to the edition or build "enterprise", which this scan did not establish` | For one edition or build, in the word the record uses |
| `the record names no release of the product, so the version was not compared` | With no release named. When such a record also needs a system the scan did not establish, both are said. An entry listed with these words is a product match, not a version match ([What a product match means](#what-a-product-match-means)) |

A lookup closes the same lines with `which was not named`. Beyond four
systems the rest are counted (`or 2 more`), and beyond three different
conditions the line ends `or under another condition the record states`.

## Scope

A product is more than the service a scan finds. OpenSSH is a server
(`sshd`) and a set of programs a person runs (`ssh`, `scp`, `sftp` and the
key tools); the Apache HTTP Server is a core, modules that are loaded by
default and many more a server may or may not load; nginx has modules a
build must ask for. Vulnerability records are filed under the product as a
whole, so a version match for an SSH server brings in the
faults of the client programs too, and a match for a web server the faults
of modules it may not have.

RaadMap reads where a record's **own published description** places the
fault, and marks the match when that is not the service:

| `scope` | When | What it means for the port |
|---|---|---|
| `client` | The description names one or more client programs of the product, as programs, and nothing of its server: no server program, no core part, no module of any kind | The port is the server. The fault concerns the people who run those programs on the machine, not the service |
| `module:<name>` | The description names one or more optional modules of the product, no core part, no client program and no module whose default the project does not state. Several modules are listed in the order named, separated by commas | The fault applies only where that module is loaded. A version cannot show that; check the server's configuration |
| absent | Everything else: the description names the server, the core, a module that is there by default, a module whose default the project does not state, both sides, or no part at all | The match may apply to the service |

What to know about it:

- **A scope never hides a match known to be exploited.** Those are listed
  first whatever their scope, each line saying its scope in its own words
  (`needs mod_rewrite`, `client-side`), and no limit cuts them.
- **Any other scoped match is listed after the unscoped ones,** under a
  line that says what the scope means, and the two groups are counted
  apart, under each port and for the scan: `Vulnerabilities: 10 matched (7
  may apply to the services found; 3 client-side or needing a module)`, as
  in the example report of [OUTPUT.md](OUTPUT.md).
- **A scope does not decide what a limit keeps; the score does.** On a
  port that matches more than the limit, the limit keeps the matches known
  to be exploited and then the highest scores, scoped or not. A scope only
  settles which of two matches with the same score is kept: the one
  without it. The readable report, the JSON lines, the XML and the HTML
  report each say how many matched in all and how many of them are scoped
  ([What is reported](#what-is-reported)).
- **A module counts as optional only when its project says so.** The same
  rule holds for every product: a module is optional only when the
  project's own documentation says it is not compiled in or loaded by
  default. For the Apache HTTP Server that is the status on each module's
  page, as the project's page "Terms Used to Describe Modules" defines it:
  an `Extension` module, "not normally compiled and loaded into the
  server", is optional, and a `Base` module, which the project documents as
  compiled and loaded by default, is treated like the core. For nginx it
  is the sentence "not built by default" on a module's page; a module built
  unless it is switched off is treated like the core. Every status and
  sentence was read on the module's own page on 2026-12-16.
- **A module whose default the project does not state gives no scope and
  withholds one.** The Apache statuses `Experimental` and `Deprecated` say
  nothing about the default, so the table files the modules that carry
  them apart (`unstated`) and claims neither that they are loaded by
  default nor that they are left out. A description that names such a
  module alone is given no scope. One that names it beside an optional
  module is given no scope either: it also places the fault in a part that
  may be loaded everywhere, so the match stays in the main list. A
  description of a fault in `mod_md` and `mod_ssl` therefore reads as one
  that may apply to the service, and one of a fault in `mod_ssl` alone as
  `module:mod_ssl`. The list is not used for nginx, and a module the
  table does not know changes nothing.
- **What the scan saw lifts a module scope.** A port that answered over TLS
  has shown the server's TLS module at work, and one that chose HTTP/2 when
  offered it has shown the HTTP/2 module. A match that needs only such a
  module is then listed with the unscoped ones. Only what the record holds
  is used (`tls`, and `alpn` of `h2` inside it), and on a port a front
  server answered it is said of the front server alone. Which module a
  feature shows is written in `db/components.yaml` (`shows`). TLS can be
  ended by something in front that the scan did not name; the lift only
  ever moves a match up into the main list.
- **The names come from each project's own documentation**, held in
  `db/components.yaml` with the page and the date each list was read.
  Today the table covers OpenSSH, the
  Apache HTTP Server and nginx. A product with no row there is never given
  a scope, and its matches read exactly as before.
- **It reads names, not meaning, and it reads a client's name strictly.**
  A name is matched as a whole word, spelt as the project spells it, so the
  program `ssh` is not found in "SSH" (the protocol) or in `ssh-agent`. A
  client program's name is often the protocol's name too, so it counts only
  where the description uses it as a program: on its own, not inside a path
  (`~/.ssh/authorized_keys`), a file name (`sftp.c`) or an address
  (`ssh://`), and not in a phrase about the protocol in general ("an ssh
  connection", "the ssh daemon", "scp requests", "via scp"). A description
  that speaks of "the client" without naming a program is given no scope.
  The reading can still be wrong, which is why a scope never hides a match
  known to be exploited and why every cut is counted.
- **It reads the first sentence.** The index keeps the first sentence of
  each description (the `summary`), which is where a description says what
  is affected. A program named only later in the full text is not seen.
- **A module the project's index does not list gives no scope**, for
  example a third-party module filed under the same product.

## What a version match means

A match says: *a record exists whose stated affected releases include the
version this service reported.* It does not say the service is vulnerable.
Check every lead before you report it. The limits, in order of how often
they matter:

- **A distribution may have patched the fault without changing the
  version.** This is the common case. Debian, Ubuntu, Red Hat and others
  carry security fixes back into the release they ship, so their OpenSSH
  "9.6p1" may contain fixes published for later releases. RaadMap sees
  only the version the service states. When the service is a
  distribution's build, check the distribution's own security tracker for
  the package revision installed.
- **A fault may need a feature that is switched off**, a module that is not
  loaded, or a configuration that is not in use. A version cannot show
  that. Where the description names the module, the match says so
  ([Scope](#scope)).
- **Not every published vulnerability can be matched.** The index holds the
  records in which the NVD states which products are affected. A record the
  NVD has not yet analysed carries no such statement and is not in the
  index. A record that names a product without any release cannot be held
  against a version: it is left out and counted, or, when it is known to be
  exploited, listed with that said
  ([Records published under a condition](#records-published-under-a-condition)).
  An empty answer therefore means "no record in the index matches", not "no
  vulnerability exists".
- **No version, no match.** Many services hide their version. A port with a product
  and no version is given its product identifiers and nothing else: a list
  of every fault a product ever had would say nothing about the service
  scanned.
- **Some answers name a protocol, not a product** (an HTTP server, a TLS
  endpoint, an SMB dialect). These have no product identifier and are never
  matched; `db/cpe.yaml` records the reason for each.
- **The edition is often unknown.** Grafana, MongoDB, HashiCorp Consul and
  Vault do not state their edition where RaadMap reads their version, so
  records for their enterprise editions alone are left out and counted,
  except one known to be exploited, which is listed with its condition. Use
  `vuln lookup -edition enterprise` when you know the edition.
- **The index covers the products RaadMap can identify**, not everything
  ever published. A lookup with `-cpe` for a product outside the table says
  the index was not built for it; it does not say "none".
- **The index ages.** Records, scores and the exploited catalogue change
  daily. An index more than seven days old is flagged by `status` and
  `lookup`.
- **A version can be wrong.** It is the service's own claim. An
  administrator can change a banner, and a proxy can answer in place of the
  server behind it.

### What a product match means

One kind of entry is listed although no version was compared at all. Its
record is in the catalogue of vulnerabilities known to be exploited, and
the publisher names the product without saying which releases are
affected. Such a record is never left out, because a fault that is being
exploited must not be missed; but nothing in it can be held against the
version the service reported.

RaadMap says so three times over, so that the entry is never read as a
version match:

| Where | What it says |
|---|---|
| The readable report | `product match, version not compared` on the entry's line, where any other match says `version match, not confirmed` |
| The JSON lines, the XML and `vuln lookup -json` | `match` is `product`, not `version` |
| Every format | The entry's condition: `the record names no release of the product, so the version was not compared` |

The example report of [OUTPUT.md](OUTPUT.md) lists one, for Jenkins on port
20024. Treat it as a question to answer, not a result: read the record and
the vendor's advisory, and find out whether the release you run is
affected. The scan's totals count it with the matches not confirmed by a
test.

## Privacy

- **Matching sends nothing.** `vuln lookup`, `vuln status` and the matching
  done after a scan read the local index and the product table and open no
  network connection.
- **A scan never updates the index.** Only `raadmap vuln update` downloads,
  and only when you run it.
- **An update says nothing about your targets.** It asks for the records of
  every product in RaadMap's table, the same list on every machine,
  whatever has been scanned and whether or not anything has. The requests
  carry a product identifier from that list, a `User-Agent` naming
  RaadMap, and your API key if you set one (to the NVD only). Like any
  download, they show your network address to the three publishers.
- **Nothing is sent to RaadMap's authors**, by any command.

## Sources and notices

The data comes from three public sources. None of the data is in RaadMap's
repository or binary: each user downloads it from its publisher. The terms
of each source, as read at the source in December 2026, are summarised
under [The terms of each source](#the-terms-of-each-source).

- **US National Vulnerability Database (NVD)**, National Institute of
  Standards and Technology: the records, scores and affected releases.
  *This product uses the NVD API but is not endorsed or certified by the
  NVD.* RaadMap keeps identifiers, dates, scores and version ranges as
  published, and shortens each description to its first sentence; a
  `summary` is therefore RaadMap's shortening, not the NVD's text.
- **CISA Known Exploited Vulnerabilities catalogue** (CC0 1.0): whether a
  vulnerability is known to be exploited. Its use does not imply
  endorsement by CISA or DHS.
- **Exploit Prediction Scoring System (EPSS)**, <https://www.first.org/epss>,
  maintained by the EPSS Special Interest Group at FIRST with scores
  generated by Empirical Security: the likelihood of exploitation.

`vuln update` and `vuln status` print these notices, and a scan's readable
report closes with them when it lists a vulnerability (the notice of each
source its index was built from). A program that shows the data to others
should show them too; `vuln.Notices()` returns them.

### The terms of each source

The conditions are summarised in our own words; where a notice must be
shown, its exact wording is quoted. The test fixtures under
`internal/vuln/testdata/` are written by hand in the sources' documented
layouts and hold made-up records only.

**US National Vulnerability Database (NVD), vulnerability API 2.0.**
Publisher: the National Institute of Standards and Technology (NIST), US
Department of Commerce. Address used:
`https://services.nvd.nist.gov/rest/json/cves/2.0`. Terms: "Terms of Use",
<https://nvd.nist.gov/developers/terms-of-use>; "Getting Started",
<https://nvd.nist.gov/developers/start-here>; NIST "Copyrights &
Disclaimers", <https://www.nist.gov/copyrights-disclaimers>.

- The API is offered for building services that search, display, analyse
  and retrieve NVD data, which is this use.
- Services that use the API are asked to show this notice prominently:
  "This product uses the NVD API but is not endorsed or certified by the
  NVD." RaadMap prints it after `vuln update` and in `vuln status`, and
  holds it as `vuln.NVDNotice` for reports.
- The NVD name may be used to say where the data came from, and may not be
  used to suggest endorsement.
- "If you modify the content accessed through the API, you may not
  attribute the source as the NVD." RaadMap keeps scores, dates,
  identifiers and version ranges as published, selects the fields it needs
  and shortens each description to its first sentence. A summary is
  therefore RaadMap's shortening of the published description, and the NVD
  holds the full record.
- Request limits: 5 requests in a rolling 30 seconds without an API key and
  50 with one; a pause of six seconds between requests is recommended; the
  default page size is to be used; automated refreshes are to run no more
  than once every two hours; an API key is personal and must not be shared.
  RaadMap waits six seconds after each answer before its next request (two
  with a key), never sets a page size, refuses to refresh an index younger
  than two hours unless forced, and reads the key from the user's own
  environment.
- The API is provided "as is", with no warranty and no promise of
  availability.

**CISA Known Exploited Vulnerabilities catalogue.** Publisher: the
Cybersecurity and Infrastructure Security Agency (CISA), US Department of
Homeland Security. Address used:
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
Licence: Creative Commons CC0 1.0 Universal,
<https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>. The
licence text says the catalogue may be used "in any legal manner", that
information at third-party links inside it stays under those sites' own
terms, and that its use gives no right to the CISA logo or the DHS seal and
is not an endorsement. RaadMap keeps only the vulnerability identifiers and
the catalogue's version and release date, follows none of the links and
uses neither mark.

**Exploit Prediction Scoring System (EPSS).** Publisher: the EPSS Special
Interest Group at the Forum of Incident Response and Security Teams
(FIRST); the scores are generated and hosted by Empirical Security. Address
used: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, the
daily file the publisher names for keeping a local copy. Terms: "Get the
Data", <https://www.first.org/epss/data>; "Frequently Asked Questions",
<https://www.first.org/epss/faq>; "FIRST Services Terms of Use",
<https://www.first.org/about/policies/terms>. No licence is stated; the
publisher's pages set these conditions:

- The scores are published "free of charge, with no registration
  required".
- "Attribution is requested when EPSS data is used in publications or
  products." RaadMap credits the scores in `vuln.EPSSNotice`, printed after
  `vuln update` and in `vuln status`.
- The lookup API is not to be used for bulk downloads or to keep a local
  copy; the daily file is. RaadMap downloads the daily file, once per
  update, and never calls the API.
- FIRST's services terms license content from its services for
  vulnerability disclosure, incident response or preventative cybersecurity
  uses, with notices left intact. Ranking the vulnerabilities a scan
  reports is a preventative use.
- Because no open licence is stated, RaadMap does not redistribute the
  scores in any form. `vuln update -no-epss` leaves the source out
  altogether.

**Official CPE Dictionary (NVD products API 2.0).** RaadMap never contacts
the dictionary at run time. The vendor and product spellings in
`db/cpe.yaml` were checked against it, under the same NVD terms, and are the
only thing taken from it. The names follow NIST Interagency Report 7695,
"Common Platform Enumeration: Naming Specification Version 2.3".

## For developers

The work is in three packages, none of which the scanner needs in order to
compile:

| Package | What it does |
|---|---|
| `internal/cpe` | Loads `db/cpe.yaml` and builds CPE 2.3 names |
| `internal/components` | Loads `db/components.yaml` and reads a description's scope |
| `internal/vuln` | Builds, opens and searches the local index |
| `internal/vulncli` | The `vuln` command |

The main program hands the words after `vuln` to the command
(`cmd/raadmap/main.go`):

```go
if len(args) > 0 && args[0] == vulnCommand {
	return vulncli.Run(context.Background(), args[1:], stdout, stderr)
}
```

After a scan it adds identifiers and vulnerabilities to the results before
any format is written (`cmd/raadmap/vulnerabilities.go`). In outline:

```go
table, err := cpe.Default()          // or cpe.Load(os.DirFS(dbDir)) with -db
// handle err
index, err := vuln.Open(dir)         // errors.Is(err, vuln.ErrNoIndex) when none was downloaded
if err != nil {
	index = nil                      // identifiers are still filled in without an index
}
parts, err := components.ForDatabase(dbDir) // the built-in table when dbDir is "" or holds none
// handle err
summary := vuln.Annotate(records, table, index, vuln.AnnotateOptions{Components: parts})
vuln.AnnotateHosts(hosts, table)
```

`Annotate` fills `Record.CPE`, `Record.Vulnerabilities` and the two totals
`Record.VulnerabilitiesMatched` and `Record.VulnerabilitiesScoped`, then
`Record.RuledOut` and its count `Record.RuledOutKnownExploited` (the records
known to be exploited that the scan ruled out, which are matches of no
port), and returns counts for the scan's closing lines:

- how many records were identified, checked and matched;
- how many vulnerabilities were listed, how many of them are known to be
  exploited, how many carry a scope and how many are listed under a
  condition the scan left open (`Conditioned`);
- how many the limit for one port left out (`Omitted`, and `OmittedScoped`
  of them with a scope);
- how many records were left out because of a condition (`Conditional`,
  none of them known to be exploited) and how many were ruled out
  (`RuledOut`, and `RuledOutKnownExploited` of them, each of which is in
  its record's `RuledOut` and in no count of matches);
- which products the index was not built for.

`AnnotateOptions.Limit` is the limit for one port: zero for the default of
50, `vuln.NoLimit` for every match. Without `Components` no match carries a
scope. `Index.Match(cpeName, version)` answers for one product, and
`Index.Lookup` gives the full answer with its counts and, in
`Result.RuledOutListed`, the records known to be exploited that the query
ruled out; `Query.Sources` says who stated each system, which is what such
an entry gives as its evidence. The rules for a record published under a
condition are in `internal/vuln/condition.go`.

The order of every list and the rule for a cut are in one place,
`internal/output/urgency.go`: `output.MoreUrgent` compares two matches,
`output.SortVulnerabilities` sorts a list in place, `output.Sorted` returns
a sorted copy and `output.Shorten` applies a limit without removing a match
known to be exploited. The JSON lines and XML writers sort what they write,
so their lists are in reporting order whatever order a record holds. The
line above each kind of scope is `output.ScopeHeading`. The list of records
ruled out has its own home, `internal/output/ruledout.go`:
`output.SortedRuledOut` orders it with the same comparator and
`output.RuledOutHeading` is the line above it. Use these; do not write a
second order.

An opened index is read-only and safe to use from several goroutines.

Tests use small hand-written fixtures in the sources' documented layouts
(`internal/vuln/testdata`), with made-up identifiers in the range
`CVE-2099-...`, and local test servers. No real data is in the repository,
and no test uses the network.

### The examples on this page

Every lookup this page shows sits between two comments in the source of the
page: one that opens with `run` and names a command, and one that closes
with `/run`. What is between them is the output of that exact command, run
through the program's own entry point in the laboratory the test suite sets
up (`internal/doclab`). Its vulnerability index is built from a recorded
fixture, the answers of the three sources in their own layouts for a dozen
invented records of three products (`internal/doclab/testdata/index`), by
the function `raadmap vuln update` calls, with the built-in tables, and
stamped with one invented time. A test runs each command and fails when the
page shows anything else, so an example cannot fall behind the program. It
uses no network beyond this machine. After a change to what a lookup
prints, rewrite the examples with:

```sh
go test ./cmd/raadmap -run DocumentedExamples -update
```

The examples of a scan in [OUTPUT.md](OUTPUT.md) and in the README are held
by the same test: each is a run of the scan against stand-in services on
the loopback address and the same index. A line of an example quoted in the
prose with a count in it must be in an example word for word, and must fit
one place of it: where an example prints the same words with one other
figure, the page quotes more of the line or writes N for the figure. A
block with no such comment before it fails another test, on every page,
unless it is input a reader types or writes: commands (fenced as `sh`), the
forms of the command line (`synopsis`), a file of the database (`yaml`) or
Go source (`go`).

The timings under [`vuln update`](#vuln-update) are approximate, and no test
repeats them.

### Adding a product

When a fingerprint reports a product name that `db/cpe.yaml` has no row
for, the test suite fails and says so. To add the row:

1. Ask the Official CPE Dictionary how the product is spelt. The
   dictionary is queried through the NVD products API; search by keyword,
   then confirm the candidate (wait six seconds between requests):

   ```sh
   curl -s 'https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=mosquitto&resultsPerPage=20'
   curl -s 'https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe:2.3:a:eclipse:mosquitto'
   ```

   Use the vendor and product of the entries that are not marked
   `deprecated`. When the dictionary files the product's releases under two
   names, list both, the one with more releases first.
2. Check whether vulnerability records still use an older spelling. For
   each candidate, `totalResults` above zero means they do:

   ```sh
   curl -s 'https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:OLDVENDOR:OLDPRODUCT&noRejected&resultsPerPage=1'
   ```

   List such a spelling under `match_also`: it is searched but never
   reported.
3. Write the row with exactly the product value the fingerprint uses:

   ```yaml
   - product: Eclipse Mosquitto
     cpe: [a:eclipse:mosquitto]
   ```

   A product the dictionary does not list, or an answer that names a
   protocol rather than a product, gets `none:` with the reason instead.
   Add `editions:` only when every service the row identifies is that
   edition or build (see the comments at the top of `db/cpe.yaml`).
4. Update the `checked` date under `dictionary`, and run `go test ./...`.
5. Run `raadmap vuln update` to build an index that includes the new
   product. Until then, a scan reports the product as not covered by the
   index.

Operating system names are added the same way under `operating_systems`,
with part `o` in place of `a`. Give a Linux distribution `family: linux`;
a system with no `family` is a family of its own. The family is what lets
a stated system rule out a record published for another
([Records published under a condition](#records-published-under-a-condition)).

### Listing a product's parts

A product gets a [scope](#scope) only when `db/components.yaml` has a row
for it. To add one:

1. Find the project's own documentation of its programs and modules: the
   page that lists what a release installs, or its module index. Read it at
   the source. Never take the names from another scanner
   ([CLEAN_ROOM.md](../CLEAN_ROOM.md)).
2. Write the row under the product's `vendor:product` from `db/cpe.yaml`,
   each list with the page it came from and the date you read it:

   ```yaml
   - id: openbsd:openssh
     name: OpenSSH
     server:
       - names: [sshd, sftp-server]
         source: https://www.openssh.com/ ("The service side consists of")
         read: "2026-12-15"
     client:
       - names: [ssh, scp, sftp]
         source: https://www.openssh.com/ ("Remote operations are done using")
         read: "2026-12-15"
   ```

   `server` holds the programs that serve, `client` the programs a person
   runs, `core` the named parts every installation has (or has unless it was
   deliberately built without them), `modules` the modules a server may or
   may not load, and `unstated` the modules the project says neither of.
   File a program where the project's page places it, and leave out one the
   page does not place.
3. Decide what is optional by the project's own words, never by habit: a
   module goes under `modules` only when the documentation says it is not
   compiled in or loaded by default. One the documentation says is there by
   default goes under `core`. One the project documents and says neither of
   goes under `unstated`, which claims nothing about the default: alone
   such a module gives no scope, and beside a module under `modules` it
   withholds that module's scope. Leave out a module the project does not
   document, such as one from a third party.
4. A `client` or `modules` name gives a scope, so it must not be a name a
   description could use by chance. Loading the table refuses one shorter
   than three characters or an ordinary English word (the list is in
   `internal/components/names.go`). Leave such a name out. If it truly
   cannot be misread, the list may say why under `safe:`, a map from the
   name to the reason.
5. When a scan can see a module at work, say so under `shows`: the feature
   (`tls` or `http2`), the modules that provide it, and the page that says
   they do. The features a record can show are named in
   `internal/components/features.go`; adding one is a code change.
6. Run `go test ./...`. The suite refuses a row whose product `db/cpe.yaml`
   does not list, a list with no source or date, a name filed twice, a
   short or ordinary client or module name with no reason, and a feature
   that names something not listed under `modules` (a module under
   `unstated` cannot be shown by a feature).
7. Check the result against real records: `raadmap vuln lookup -limit 0
   <product> <version>` shows which matches moved, and why.
