# Governance

This page says who decides what goes into RaadMap, how a decision is made and recorded,
how someone becomes a maintainer, and which rules are protected from ordinary change.

## The maintainer

RaadMap is made by Hassan A., Security Engineer, CortexTrace, and the CortexTrace
team. Hassan A. is its maintainer, and there is one maintainer today. The
maintainer is reached at `info@cortextrace.com`.

The maintainer:

- reviews and merges contributions ([CONTRIBUTING.md](CONTRIBUTING.md));
- makes releases, and records what each one changes ([CHANGELOG.md](CHANGELOG.md));
- receives and handles vulnerability reports ([SECURITY.md](SECURITY.md));
- enforces the code of conduct ([CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md));
- keeps the record of what is compiled into RaadMap and under which licences
  ([THIRD_PARTY.md](THIRD_PARTY.md), [NOTICE](NOTICE));
- is responsible for everything in the repository, whoever wrote it.

## How decisions are made today

**The maintainer decides.** With one maintainer this is the honest description, and it
is written down so that nobody has to guess.

- **Anyone can propose.** Open an issue, or a pull request for a small change. A large
  change or a new feature starts as an issue, so the direction is agreed before the work
  is done.
- **Discussion is public**, in the issue or the pull request, except for vulnerability
  reports and code of conduct reports, which are private.
- **The decision comes with its reason**, in the issue or the pull request, where
  anyone can read it later. A proposal that is declined is told why.
- **A decision can be revisited** when there is something new to weigh: a measurement, a
  fault, a change in a standard or in a data source's terms. Asking again with nothing
  new does not reopen it.

## Becoming a maintainer

More maintainers are welcome when the work shows who they should be. There is no
application form. The path is:

1. **Contribute over time.** Fingerprints, fixes, reviews of other people's pull
   requests, careful answers in issues.
2. **Show the judgement the project depends on**: contributions whose sources are always
   clean and recorded, changes that keep the defaults gentle, and code and prose a
   newcomer can read.
3. **Be invited.** The maintainer invites a contributor, or a contributor may ask in an
   issue to be considered.

A new maintainer:

- confirms in writing, in the pull request that adds their name, that they have read
  the clean-room rule in [CONTRIBUTING.md](CONTRIBUTING.md) and are bound by it, and
  says if they have ever worked
  on or closely read another scanner's code or data, so that the parts of RaadMap that
  knowledge touches can be kept away from them;
- protects their account with two-factor authentication;
- is added to this page and to [AUTHORS](AUTHORS).

When there is more than one maintainer, this page will be changed first to say how they
decide together. Until it says otherwise, a change to a protected rule below needs every
maintainer to agree.

A maintainer who steps back says so and is thanked in [AUTHORS](AUTHORS). A maintainer
who breaks the clean-room rule or the code of conduct is removed.

## The protected rules

Two sets of rules are what RaadMap is. They are not changed to let one contribution in,
and no pull request changes them on its own.

### The clean-room rule

Nothing in RaadMap is derived from another scanner's code, data, scripts or manual, or
from any software whose licence is not compatible with the Apache License 2.0.
[CONTRIBUTING.md](CONTRIBUTING.md), "The clean-room rule", is the rule in full, and
[CLEAN_ROOM.md](CLEAN_ROOM.md) states it for a reader. It is protected in these ways:

- **Every fingerprint states its source**, and the test suite refuses one that does not
  (`db/db_test.go`). A source of the kind `third-party` must name an entry in
  [THIRD_PARTY.md](THIRD_PARTY.md), and a test checks that the entry exists.
- **Every observation is kept and replayed.** The collector's record of what each
  observed build said is in `db/observations/`, with the image digest, and the tests
  replay it through the matcher. A reader can see where an entry came from and repeat
  the observation.
- **Every contributor attests in words**, in the pull request template, that the
  contribution follows the rule, and signs off every commit
  ([CONTRIBUTING.md](CONTRIBUTING.md)).
- **A contribution whose source cannot be shown to be clean is declined.** If one is
  found after it was merged, it is removed, the part is written again from a clean
  source by someone who has not seen the tainted one, and the event is recorded in
  [CHANGELOG.md](CHANGELOG.md).
- **A new dependency or a third-party collection** is accepted only under a permissive
  licence, checked at its source and recorded in [THIRD_PARTY.md](THIRD_PARTY.md) with
  the version and the date.

### The scope rules

RaadMap is for assessing systems its user is authorised to assess. Three rules follow,
and [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md) explains them to users.

- **No evasion options.** An option whose purpose is to keep a scan from being seen or
  traced by the people defending a network is out of scope and will not be added. Those
  spellings are recognised and refused with the reason, from one table in the code
  (`internal/cli/refusals.go`), and the list in [docs/REFERENCE.md](docs/REFERENCE.md)
  is generated from that table and checked by the tests.
- **Ordinary questions only.** Every probe is a request an ordinary client of its
  protocol sends when it connects. None offers a credential, none changes data on the
  server, and none is built to stress or crash a service. Each probe records the
  specification it follows ([docs/DATABASE.md](docs/DATABASE.md)).
- **Gentle defaults.** The default pace, the ceiling on the rate, the limit on how many
  addresses a run may expand to, and the rule that an option is accepted only when
  RaadMap does what it asks are deliberate. The defaults and the limits are stated in
  [docs/REFERENCE.md](docs/REFERENCE.md). A change may make a default gentler. Making
  one less gentle is a change to a protected rule.

### Changing a protected rule

A protected rule changes only when all of these are true:

1. The change is proposed in an issue of its own, not inside a pull request for
   something else.
2. The maintainer agrees (every maintainer, once there is more than one) and writes the
   reason in that issue.
3. For the clean-room rule, or anything that touches a licence or a data source's terms,
   legal advice has been taken first.
4. The pages that state the rule are changed in the same pull request as the code.

## Licence and ownership of contributions

RaadMap is released under the Apache License 2.0 ([LICENSE](LICENSE),
[NOTICE](NOTICE)). A contributor keeps the copyright in what they wrote and licenses it
under the same licence by signing off their commits under the Developer Certificate of
Origin ([CONTRIBUTING.md](CONTRIBUTING.md)). There is no contributor licence agreement.

## Changing this page

This page is changed by pull request like any other, and the maintainer decides. A
change to how decisions are made is announced in [CHANGELOG.md](CHANGELOG.md).
