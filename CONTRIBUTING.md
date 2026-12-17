# Contributing to RaadMap

Thank you for wanting to help. This page says what is welcome, the one rule that cannot
be bent, how to build and test, how to add a fingerprint step by step, and how a pull
request is reviewed.

By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md). A
vulnerability in RaadMap is reported privately, as [SECURITY.md](SECURITY.md) says, and
never in an issue or a pull request.

Contents: [What is welcome](#what-is-welcome) · [The clean-room rule](#the-clean-room-rule) ·
[Set up, build and test](#set-up-build-and-test) ·
[Adding a fingerprint](#adding-a-fingerprint) · [Code style](#code-style) ·
[Documentation](#documentation) · [Commit messages](#commit-messages) ·
[Sign your work](#sign-your-work-the-developer-certificate-of-origin) ·
[How a pull request is reviewed](#how-a-pull-request-is-reviewed)

## What is welcome

- **Fingerprints from your own observations.** You ran a service yourself, recorded how
  it answers with the collector, and wrote an entry from what you saw. This is the most
  useful contribution there is.
- **Probes and fingerprints written from standards.** An RFC, or a specification a
  standards body or the product's own vendor publishes.
- **Fixes**, with a test that fails before the fix and passes after it.
- **Documentation**: corrections, clearer wording, a missing example.
- **Reports**: a service RaadMap did not identify, an answer it read wrongly, a line of
  a report that misleads. Use the issue templates.

Talk first, in an issue, before you write a large change or a new feature. Two kinds of
change are never accepted, whatever their quality:

- anything that breaks the clean-room rule below;
- an option whose purpose is to hide a scan from the people defending a network, or a
  change that makes RaadMap's defaults less gentle. [GOVERNANCE.md](GOVERNANCE.md)
  explains why these are fixed.

## The clean-room rule

**Read this section before you write anything. It is binding on everyone who
contributes.**

RaadMap is written independently ([CLEAN_ROOM.md](CLEAN_ROOM.md)) and released under the
Apache License 2.0. That is only possible because nothing in it is derived from software
under another licence. One contribution that was, however small, would put the whole
project at risk, so the rule is applied in full, with no exception for a single line or
a single pattern.

**Never:**

- read, copy, translate or paraphrase any part of Nmap's code or data, or anything it
  ships, for anything at all;
- read the code or the data of any tool under the GPL, the AGPL, the LGPL, a
  "non-commercial" licence or no licence at all, in order to write anything for
  RaadMap. Running such a tool in a laboratory to see how it answers is observation,
  and allowed;
- use a web page, a search result or a snippet that quotes such a file, or write from
  your memory of one;
- copy another tool's help or manual wording. Every description in RaadMap is written
  in our own words.

**Allowed:**

- **Your own observation.** Run a real service and record how it answers. Running a
  product is use, not copying, so this is allowed whatever the product's licence is.
- **Public standards and vendor documentation.** A protocol RFC, a standards body's
  specification, the product's own manual, and the product's own source code where its
  licence is permissive (MIT, BSD, Apache-2.0, ISC; MPL-2.0 for reading only).
- **Another scanner as a yardstick for results only.** You may run one beside RaadMap
  against a host you are authorised to scan and compare what each reports. When the other
  tool names a service RaadMap missed, that tells you what to observe next. It never
  tells you how to match it, and you do not look.
- **Fingerprint collections and detector code under a permissive licence** (MIT, BSD,
  Apache-2.0, ISC), once the maintainer has checked the licence at a pinned commit and
  recorded the source, its copyright line, its licence text and what was taken in
  [THIRD_PARTY.md](THIRD_PARTY.md). Their data is converted by `tools/convert` and never
  edited by hand; code is ported into RaadMap's own probe engine. Ask in an issue
  before you propose a new source.

**Every fingerprint carries its source.** Each entry in the database has a `source`
field that says where its knowledge came from: `observed` (with the exact image and
digest), `rfc` (with the RFC number), `vendor-docs` (with an `https` link) or
`third-party` (with the entry in `THIRD_PARTY.md`). The test suite refuses an entry
without one.

If you have worked on another scanner's code or data, or have read it closely, say so
when you open your pull request, and contribute to parts of RaadMap that knowledge does
not touch. If you are not sure whether something is allowed, ask before you read it, not
after.

## Set up, build and test

You need:

- **Go 1.26.4 or later** (the version `go.mod` names). RaadMap has three dependencies,
  which Go fetches for you. [THIRD_PARTY.md](THIRD_PARTY.md) records the version of
  each and where its licence was checked:
  - `go.yaml.in/yaml/v3` (MIT and Apache-2.0), which reads the fingerprint database;
  - `golang.org/x/net` (BSD-3-Clause), the Go project's own networking library, which
    local network discovery uses;
  - `golang.org/x/sys` (BSD-3-Clause), the Go project's own system call library, which
    `golang.org/x/net` needs.
- **Docker**, only if you will observe a service with the collector.

```sh
git clone https://github.com/CortexTrace/raadmap.git
cd raadmap
go build ./cmd/raadmap
./raadmap --version
```

Before every commit, run all four of these. Each must pass:

```sh
gofmt -l .           # prints nothing when every file is formatted
go vet ./...
go test ./...
go test -race ./...
```

The tests connect to nothing but your own machine, and no test uses the internet. The
whole suite takes about a minute; `internal/scan` is the slow part.

Some pages and files are generated from the program, and a test fails while they
disagree with it:

| When you change | Run | It rewrites |
|---|---|---|
| An option, a spelling, a timing template or a refusal | `RAADMAP_UPDATE_REFERENCE=1 go test -run TestReferenceIsCurrent ./internal/cli/` | The generated blocks of `docs/REFERENCE.md` |
| A report format | `go test ./internal/output -run 'Golden\|Documentation' -update` | The golden files in `internal/output/testdata` and the examples in `docs/OUTPUT.md` |

| The look of the readable report on a terminal: a colour, the layout of a line | `tools/screenshots/make.sh` | The pictures of a terminal in `docs/images`, each from a fresh run, on a dark and a light theme. It needs Node.js and a Chromium browser, which the script's first lines describe. It also writes `docs/images/transcripts.sha256`, the record of the runs the pictures show, and `TestThePicturedRunsAreColouredAndNameNoOne` fails while a picture is older than the output it shows |

Read the difference before you commit it. Never edit a generated block by hand.

Two fuzz tests can be run for longer when you touch what they cover:

```sh
go test ./internal/output -run '^$' -fuzz FuzzUntrustedText -fuzztime 30s
go test -run '^$' -fuzz FuzzParse -fuzztime 30s ./internal/cli/
```

**Scan only systems you own or are authorised in writing to test.** Development needs
nothing else: every example and every test uses `127.0.0.1`. The engines hold a test to
that themselves: in the tests, a connection, a datagram, an echo request, a question to
the system's resolver or a download by an update command that is for anything but this
machine stops the program with a message that names what was about to be reached
(`internal/realnet`). A test of another address gives the code under test a scripted
network or a scripted resolver, and a test of an update names a server of its own on
this machine.

The guard is switched on by the tests of each package that can reach the network, in a
test file of its own:

```go
func init() { realnet.Guard() }
```

A new package whose tests are built with the scan, local network discovery, the lookup
of names, the target parser or one of the two update commands needs that file too, and
a test fails until it has one.

## Adding a fingerprint

[docs/DATABASE.md](docs/DATABASE.md) is the full guide: the schema, every probe, the
order of matching and the source rules. This is the short path through it.

The collector, `tools/observe`, starts an image in a throwaway container named
`raadmap-fp-<name>`, publishes the service's port on `127.0.0.1` only, waits until the
service answers, runs every RaadMap probe against it, and writes an observation file.
It removes the container when it finishes, including after an error or Ctrl-C. It never
pulls an image unless you pass `-pull`, and it refuses an image that has no registry
digest, because a local build cannot be cited.

1. **Observe the service.** Choose a small official image and tag:

   ```sh
   go run ./tools/observe \
     -image memcached:1.6-alpine -name memcached-16 -port 11211 \
     -family memcached -version-cmd "memcached -V" \
     -out db/observations/memcached-1.6-alpine.yaml
   ```

   `-image`, `-port` and `-family` are required. `-version-cmd` runs inside the container
   to record the version the product reports about itself, which is the ground truth the
   fingerprint is checked against. Other flags: `-env KEY=VALUE` and
   `-mount HOST:CONTAINER` (read-only), both repeatable; `-ready` for a slow start;
   `-settle` for an application that shows a starting-up page first; `-keep` to keep more
   of each answer; `-pull`; `-platform`. Anything after the flags is the container
   command. Put a throwaway password in `-env`, never in the container command: the
   observation records the names of the environment variables and not their values.

   Where a product has no official image, start an official base image pinned by digest
   and install the product in the container command, as
   [docs/DATABASE.md](docs/DATABASE.md) shows. Configurations and minimal applications an
   observation needs go in `tools/observe/recipes/<product>/`.

2. **Read the observation.** `answers` quotes every reply. `matches` shows what the
   database already makes of each answer. `detail` shows what a scan of this build would
   report beyond product and version. `drafts` proposes entries for the answers nothing
   specific matched.

3. **Write the entry.** Take the draft, rename its `id`, set `service` and `product`,
   and widen the pattern only as far as the answers you observed justify. Keep `source`
   pointing at the exact `image@sha256:digest`. Move the entry into `db/<family>.yaml`
   and add the build to that file's `observed` list. Put a narrower entry above a broader
   one in the same file. Before you accept a draft made from a page title, ask whether
   the title names the product or only that installation.

4. **Observe a second version** where a small tag exists, so the pattern is shown to
   hold for more than one build.

5. **Add the expectations.** List the observation file in the `expected` table of
   `db/observations_test.go`, with the product, version and operating system the replay
   must reach. Add a line to `expectedAnswers`, in `db/observation_answers_test.go`, for
   each detail and for each entry that matches a later answer.

6. **Give the product its identifier.** If the product name is new, the test suite fails
   until `db/cpe.yaml` has a row for it.
   [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md), "Adding a product", says how to
   check the spelling at its source and what to write when a product has no identifier.

7. **Run the checks** from the section above. The test suite loads the whole database and
   replays every stored observation through the matcher, so an edit that breaks a proven
   entry fails.

8. **Tidy up.** Remove any image you pulled only for the observation, one at a time, and
   compare image IDs before you delete: [docs/DATABASE.md](docs/DATABASE.md) explains the
   trap.

9. **Update the documentation**: the coverage table in `README.md` and, where the
   service does not state its version or cannot be told from another, "What is not
   identified yet" in [docs/DATABASE.md](docs/DATABASE.md).

**A fingerprint from a standard or from vendor documentation** needs no observation. Its
`source` is `kind: rfc` with the RFC number, or `kind: vendor-docs` with the `https`
address of the document. Add a line to `expectedAnswers` with an answer written as the
document lays it out, and say in the pull request that it has not been observed.

**A new probe** must be something an ordinary client of that protocol sends when it
connects. It must not offer a credential, must not change anything on the server, and
must not be built to stress or crash a service. Record the specification it follows beside it, as
the probes in `internal/probe` do.

**What an observation file must not hold.** Observe only services you run yourself, in
the collector's container. Never add an answer captured from someone else's system, and
never paste in output from another scanner. The collector already replaces private and
link-local addresses in an answer with zeros.

## Code style

The code is written so that someone new to it can read it. Hold a change to the standard
of the code around it:

- **A doc comment on everything public**: every package, exported type, function,
  constant and field, as a full sentence that starts with the name. Comments say why, or
  state a fact the code cannot; they do not repeat the code.
- **Named constants.** A number or a string with a meaning gets a name and a comment. A
  limit on untrusted input is always a named constant.
- **Small functions** that do one thing.
- **Files under about 400 lines.** Split a file that grows past that, tests included.
- **UK spelling** in code, comments, messages and documentation (`sanitise`,
  `initialise`, `colour`, `licence` for the noun).
- **No em dashes**, in code or prose. Use a comma, a colon or a full stop.
- **Plain words.** Messages and documentation are written for a reader meeting the
  subject for the first time.
- **Untrusted input stays untrusted.** Anything a scanned service sent is bounded and
  cleaned before it is stored or printed ([SECURITY.md](SECURITY.md), "How RaadMap
  handles hostile input"). A new field taken from an answer needs a bound and a test
  that feeds it hostile text.
- **No new dependency** without an issue first. Only permissive licences (MIT, BSD,
  Apache-2.0, ISC) are accepted, and each is recorded in
  [THIRD_PARTY.md](THIRD_PARTY.md) with where its licence was checked. A module that is
  compiled into the program is also named in [NOTICE](NOTICE), with its copyright
  notice, and in the list above under "Set up, build and test". A test fails while
  `go.mod` names a module that one of the three does not name on a line of its own, with
  its path at the start and its licence.
- **Errors are handled or returned**, never dropped. An option is accepted only when
  RaadMap does what it asks; anything else is refused with a message, never silently
  ignored.

## Documentation

A change that alters what RaadMap does updates the page that describes it, in the same
pull request:

| Change | Page |
|---|---|
| An option, a default, a refusal | `docs/REFERENCE.md` (generated blocks, see above) and `README.md` where it is mentioned |
| An option added, renamed or described anew | The kept manual page and completion scripts as well, rewritten with `RAADMAP_UPDATE_PACKAGING=1 go test ./internal/manual ./internal/completion` (`docs/PACKAGING.md`) |
| What a release holds, or how one is built or installed | `docs/PACKAGING.md`, and the install section of `README.md` |
| A report format or a field | `docs/OUTPUT.md` |
| A fingerprint, a probe, a detail | `docs/DATABASE.md`, and the coverage table in `README.md` |
| Vulnerability matching or a data source | `docs/VULNERABILITIES.md` |
| A new dependency | `THIRD_PARTY.md`, `NOTICE` and the list under "Set up, build and test" |
| Anything a user will notice | A line under "Unreleased" in `CHANGELOG.md` |

Every statement in the documentation must be true of the code. Every example scans
`127.0.0.1`.

Write about the program: what it does and why. A page, a comment or a record does not
say who wrote a change, who asked for it or checked it, or which commit made it. The
history of a change belongs in its commit message and its pull request.

## Commit messages

RaadMap uses [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), as
its history shows. A message has three parts, each separated from the next by an empty
line:

1. the subject, `type(scope): what the commit does, in the imperative`;
2. the body: why the change was made, and anything a reader of the change needs to know
   that the difference does not show;
3. the sign-off, `Signed-off-by: Your Name <your address>`, which `git commit -s` adds
   for you (see below).

- **Types in use:** `feat`, `fix`, `docs`, `test`, `refactor`, and `chore` for
  housekeeping that changes no behaviour.
- **Scope** is the package or area, and may be left out for a change that spans several:
  `scan`, `probe`, `fingerprint`, `db`, `output`, `cli`, `cmd`, `targets`, `ports`,
  `cpe`, `vuln`, `vulncli`, `observe`, or the name of a page for a `docs` commit.
- **Subject:** lower case after the colon, no full stop, and short: aim for 72
  characters or fewer.
- **One change, one commit.** A fingerprint and its observation and expectations belong
  together; an unrelated tidy-up does not.

Examples of subjects:

- `feat(targets): accept IPv6 ranges`
- `fix(cli): stop guessing an option name from two letters`
- `docs(database): document detail, applications and the port registry`
- `test: split three test files that had grown past four hundred lines`

You are responsible for every line you submit, the clean-room rule included.

## Sign your work: the Developer Certificate of Origin

Every commit in a pull request must be signed off. Signing off is how you state that you
have the right to submit the work under RaadMap's licence. It is a statement, not a
transfer: you keep the copyright in what you wrote, and you license it under the Apache
License 2.0 like the rest of RaadMap. There is no separate contributor agreement to
sign.

Add the sign-off with `-s`:

```sh
git commit -s -m "fix(scan): count a refused connection once"
```

That appends the line `Signed-off-by: Your Name <your address>`, with your name and
address taken from your Git configuration.

Use your real name, or the name you are known by; an anonymous sign-off cannot be
accepted. To sign off commits you have already made, run `git commit --amend -s` for the
last one or `git rebase --signoff main` for a branch.

By signing off you certify the Developer Certificate of Origin, version 1.1. Its text is
in the file [DCO](DCO), in full and unchanged from <https://developercertificate.org/>.
In short, you certify that you wrote the contribution or otherwise have the right to
submit it under the licence of the file, and that you understand the contribution and
the record of it, your sign-off included, are public and kept.

For RaadMap, signing off also carries the clean-room attestation: you state that
nothing in the contribution was derived from another scanner's code, data, scripts or
manual, or from any tool whose licence the clean-room rule excludes.

## How a pull request is reviewed

1. **Open the pull request against `main`** and fill in the template. It asks you to
   confirm the checks, the documentation, the clean-room attestation in words, and the
   sign-off.
2. **The maintainer reviews it.** RaadMap has one maintainer today, so allow some days.
   There are no hosted checks on the repository yet: the maintainer runs `gofmt`,
   `go vet` and the tests, plain and with `-race`, on your branch.
3. **What the review looks at**, in this order:
   - the clean-room rule: where the knowledge came from, and a `source` on every
     fingerprint;
   - scope: every probe is something an ordinary client sends, the defaults stay gentle,
     nothing helps a scan hide;
   - safety: text from a service is bounded and cleaned, with a test;
   - correctness, with tests that would fail without the change;
   - readability, by the code style above;
   - documentation and the changelog.
4. **Changes may be asked for.** Push further commits to the same branch; do not open a
   new pull request.
5. **Merging.** The maintainer merges when the review is satisfied, and may tidy the
   commit messages in doing so.

A pull request can be declined: because it is out of scope, because its source cannot be
shown to be clean, or because the maintainer cannot take on maintaining it. The reason
is always given. [GOVERNANCE.md](GOVERNANCE.md) says how decisions are made.
