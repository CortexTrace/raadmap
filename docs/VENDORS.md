# Makers of network devices

Every network device has a hardware address, written like
`3c:22:fb:01:02:03`. The first part of that address belongs to a block the
IEEE Registration Authority assigned to an organisation, usually the maker
of the device or of its network chip. RaadMap can name that organisation
for each device it finds on a local network.

Three things to know before you rely on it:

1. **The lists are not part of RaadMap.** The IEEE publishes them but
   states no terms for reusing them, so RaadMap carries no copy. You
   download them once with `raadmap vendor update`. Until you do, the
   vendor column says how. See [Why the lists are not built in](#why-the-lists-are-not-built-in).
2. **Lookups are offline.** A scan never downloads anything. Only
   `raadmap vendor update` uses the network, and what it asks for is the
   same on every machine. See [Privacy](#privacy).
3. **A vendor is a lead, not proof.** It names who the block was assigned
   to. Software can set any address it likes, and many phones and laptops
   now use a random address on each network. Such an address is reported
   as locally administered and is never given a vendor. See
   [Kinds of address](#kinds-of-address).

## Quick start

```sh
# 1. Download the IEEE's lists (four requests, about twenty seconds)
raadmap vendor update

# 2. See what the local copy holds
raadmap vendor status

# 3. Ask about one or more addresses
raadmap vendor lookup 3c:22:fb:01:02:03 da:a1:19:12:34:56
```

A lookup prints one line for each address: the address, its kind, and the
organisation or the reason there is none. This example is a run against the
small registry of the documentation's laboratory (`internal/doclab`), whose
organisations are all made up; a test runs the command again and fails when
the page shows anything else:

<!-- run: raadmap vendor lookup 3c:22:fb:01:02:03 70:b3:d5:a0:10:01 fc:ff:ff:00:00:01 da:a1:19:12:34:56 01:00:5e:00:00:fb -->
```text
3c:22:fb:01:02:03  universal  Example Maker Ltd
70:b3:d5:a0:10:01  universal  Small Block Studio
fc:ff:ff:00:00:01  universal  (not in the registry)
da:a1:19:12:34:56  local      (names no maker)
01:00:5e:00:00:fb  group      (names no maker)
```
<!-- /run -->

## How it fits with a scan

The registry is used wherever RaadMap reports a hardware address, and that is
wherever it finds a device on a network this machine is directly attached to
([DISCOVERY.md](DISCOVERY.md)):

```sh
# Every device on the local network, each with its hardware address and its maker
raadmap --local-network

# The same for this machine's loopback address, which has no hardware address to name
raadmap --local-network 127.0.0.1
```

- **A local network discovery** (`--local-network`, `-sn`) gives the maker under each
  address, after `Hardware address:`, and in the `VENDOR` column of its table of
  devices. It also asks each device for the names it gives itself; that is the work of
  another part of RaadMap and uses no registry.
- **An ordinary scan of ports** reports the hardware address and the maker of a
  target on an attached network too, and asks the device nothing for it.
- **Every format carries it.** The JSON lines and the XML document have the maker as
  `vendor` and the kind of address as `address_kind`; the line form has it in brackets
  after the hardware address ([OUTPUT.md, section 6](OUTPUT.md#6-devices-on-the-local-network)).
- **Without a copy** the hardware addresses are reported all the same, with their
  kind, and the report closes with one note that says no maker is named and how to
  download the registry. An address the registry does not list has no maker and no
  note: the two cases are told apart.
- **A scan never downloads.** Only `raadmap vendor update` uses the network. The copy
  is read once, at the first hardware address of a run.

Because `vendor` as the first word is this command, a host of that name is scanned
with `--targets vendor`.

## The commands

<!-- run to "  lookup ": raadmap vendor help -->
```text
Usage: raadmap vendor <command> [flags]

Commands:
  update   Download the IEEE's public lists of hardware address blocks.
  status   Show when the local copy was downloaded and what it holds.
  lookup   Name the maker of one or more hardware addresses.
```
<!-- /run -->

Each command prints its own flags with `-h`. Results go to standard
output; progress and errors go to standard error. The exit status is `0`
when the command did what was asked, `1` when it could not finish (or when
`status` or `lookup` finds no copy), and `2` for a mistake on the command
line. A flag or argument RaadMap does not know is refused with a message;
it is never ignored.

### `vendor update`

| Flag | Meaning |
|---|---|
| `-dir <path>` | Directory of the local copy (see [Where the copy lives](#where-the-copy-lives)) |
| `-force` | Download even if the copy in place is less than a day old |
| `-q` | Print no progress |

An update needs no special privileges and is run as yourself. Run as root through
`sudo` it is refused, because it would leave files owned by root in your own folders.

What an update does:

- **It downloads four lists from the IEEE's own server**, one request each:
  the three registries blocks are assigned from today (MA-L, MA-M and
  MA-S) and the older Individual Address Blocks (IAB), a registry MA-S
  replaced in 2014 but whose blocks equipment still in use carries.
- **It uses HTTPS only**, and refuses a redirect to anything else.
- **It is polite.** It names itself in its `User-Agent` header, waits a
  second between lists, and does nothing when the copy in place is less
  than a day old, unless you give `-force`. A network error or a busy
  server is tried up to three times.
- **It replaces the copy in one step.** The new copy is written beside the
  old one and switched in with a single rename, after every list has
  arrived and been read. A failed or interrupted update leaves the copy you
  had exactly as it was.
- **It bounds everything it reads.** Each list has a size limit and a limit
  on its rows, and an answer that is not a list in the expected layout (a
  web page, for example) is refused. Organisation names are stripped of
  control characters and cut to 120 characters before they are stored.
- **It keeps only what it needs:** each block's number and the
  organisation's name. The postal addresses in the lists are not stored.

What to expect, as of December 2026: an update reads about 59,000 rows
(about 41,000 from MA-L, 7,000 from MA-M, 7,000 from MA-S and 4,600 from
IAB), takes about 20 seconds and leaves a copy of about 1.8 MB. A few blocks
are listed more than once and are kept once.

### `vendor status`

| Flag | Meaning |
|---|---|
| `-dir <path>` | Directory of the local copy |

It reads the copy and uses no network. It shows where the copy is, when it
was downloaded, how many blocks it holds from each list, and whether it is
more than 90 days old. The IEEE keeps assigning blocks, so an old copy
leaves the newest equipment without a name; it does not name older
equipment wrongly.

### `vendor lookup`

```synopsis
raadmap vendor lookup [flags] ADDRESS [ADDRESS ...]
```

| Flag | Meaning |
|---|---|
| `-dir <path>` | Directory of the local copy |

An address may be written with colons (`3c:22:fb:01:02:03`), hyphens
(`3C-22-FB-01-02-03`), dots (`3c22.fb01.0203`) or no separator
(`3c22fb010203`), in upper or lower case. A group written without its
leading zero, as some systems print it (`0:1c:b3:9:85:15`), is accepted
too. Anything else is refused before any answer is printed. A lookup uses
no network.

### Where the copy lives

In this order: the directory given with `-dir`; the directory named by the
`RAADMAP_VENDOR_DIR` environment variable; a folder in your user cache
directory (`~/.cache/raadmap/vendor` on Linux,
`~/Library/Caches/raadmap/vendor` on macOS, `%LocalAppData%\raadmap\vendor`
on Windows). The copy is downloaded data that can always be fetched again,
which is what a cache directory is for.

The directory holds one file, `registry.tsv`. It is plain text you can
read: a few header lines that start with `#` (when the copy was downloaded
and from which lists), then one line for each block, its number in
hexadecimal, a tab, and the organisation. Six digits are a large block,
seven a medium one and nine a small one.

## Kinds of address

Two bits in the first byte of a hardware address say what kind it is (RFC
9542 section 2.1.1).

| Kind | What it means | Vendor |
|---|---|---|
| `universal` | The address comes from a block the IEEE assigned | The organisation, when the copy lists the block |
| `local` | The address is locally administered: chosen by software or by an administrator. Phones, tablets and laptops that use a different random address on each network have this kind, and so do many virtual machines and containers | Never |
| (none) | The address names a group of devices (multicast or broadcast), not one device | Never |

A local address is never given a vendor, even when its bytes happen to
fall inside a block someone holds: nobody assigned that address, so naming
a maker for it would be a guess presented as a fact.

## How a vendor is chosen

- **The most specific block wins.** The IEEE divides some large blocks
  (2^24 addresses) into medium (2^20) and small (2^12) ones and assigns
  those separately. The large block is then listed under the registration
  authority's own name, and the smaller block names the real holder.
  RaadMap looks for the small block first, then the medium, then the
  large.
- **The registry itself is never named as a maker.** An address inside a
  divided large block, but in none of its listed pieces, gets no vendor
  rather than the registration authority's name. RaadMap recognises a
  divided block from the lists themselves (a smaller block lies inside
  it), not from any name. In the lists of 2026-12-15 every one of the 444
  divided blocks was held by the registration authority, so no maker's
  block is hidden by this.
- **A block listed for more than one organisation names them all**, joined
  with ` / `. A handful of early blocks are listed this way.
- **`Private` is the registry's own word** for a holder that asked not to
  be named.
- **A block the copy does not list has no vendor.** Either it has never
  been assigned or your copy is older than the assignment.

What the name does and does not tell you: it is the organisation the block
was assigned to. That is often the maker of the network chip or module
inside the device, or a contract manufacturer, and not the brand on the
box. Treat it as a strong hint about what a device is, and confirm with
its names and open ports.

## Privacy

- **A lookup sends nothing.** Scans and `vendor lookup` and `vendor status`
  read a file on your machine.
- **An update says nothing about your network.** It asks the IEEE's server
  for the same four files whatever you have scanned, and sends no address,
  no count and no identifier. Like any download, it shows the server your
  internet address and the `User-Agent` line `RaadMap vendor registry
  update`.
- **Nothing is sent to RaadMap's authors**, by any command.

## Why the lists are not built in

The IEEE Registration Authority publishes the lists on its own website and
invites visitors to download each one, but neither that page nor its
questions and answers states a licence or any terms for reusing them, and
the page carries the IEEE's copyright notice. RaadMap is released under
the Apache License 2.0 and only includes data whose terms allow it, so the
lists are left where they are and each user downloads them from the
publisher.

The addresses are the ones the registration authority's own page,
<https://standards.ieee.org/products-programs/regauth/>, links for
downloading each public listing, written with `https://`:
`https://standards-oui.ieee.org/oui/oui.csv` (MA-L),
`https://standards-oui.ieee.org/oui28/mam.csv` (MA-M),
`https://standards-oui.ieee.org/oui36/oui36.csv` (MA-S) and
`https://standards-oui.ieee.org/iab/iab.csv` (IAB). The IEEE states no
limit on requests. An update sends one request for each list, names itself
in the `User-Agent` header, waits a second between lists, and leaves a copy
less than a day old alone unless forced. The test fixtures in
`internal/maker/` are written by hand in the lists' layout and hold made-up
organisations only.

The cost is one command before the vendor column fills in. The gain is
that the copy is as new as your last update, not as old as your copy of
RaadMap.

## Text from the registry is untrusted

An organisation's name is text someone else wrote, and the copy is a file
on disk that anything could have edited. Names are stripped of control
characters and bounded when the copy is built and again when it is read,
and the report writers clean them once more like any other text a device
or a service supplied. No name can put an escape sequence on your terminal
or start a line of its own in a report.

## For developers

The package is `internal/maker`. Local network discovery uses:

| Call | What it gives |
|---|---|
| `maker.Lookup(hardwareAddress string) (vendor string, kind string)` | The organisation and the kind (`output.AddressUniversal` or `output.AddressLocal`), from the copy in the default directory. Never uses the network |
| `maker.Note() string` | What to print in place of a vendor when the copy cannot answer: how to download it, or how to replace a damaged one. Empty when the copy is in place |
| `maker.Fill(n *output.Neighbour)` | Writes `HardwareAddress` in its normal form, `AddressKind` and `Vendor` into a device's record |
| `maker.Load(dir)` and `(*Table).Lookup` | The same lookup from a copy you hold yourself |
| `maker.Run(ctx, args, stdout, stderr) int` | The `vendor` command, called by the main program as the `vuln` command is |

The default copy is read once for the life of the program, on the first
lookup. The main program joins `maker.Lookup` and `maker.Note` to local
network discovery in `cmd/raadmap/local.go`, and hands the words after
`vendor` to `maker.Run`. Every line the commands print leaves through the
one writer that makes a line safe for a terminal (`internal/terminal`), and
a test reads this package's source and fails for a write past it.

The package is called `maker`, not `vendor`: the Go tool treats a directory
named `vendor` as copies of other people's code, skipping what lies beneath
it in `./...` and leaving it out of a published module.

### Why it works this way

- **Four lists, not three.** MA-L, MA-M and MA-S are the registries in use.
  The IAB list is downloaded as well because the blocks it assigned are
  still in equipment, and without it such an address would be named after
  the registration authority, which holds the enclosing large block.
- **A divided block's own entry is not a vendor.** Reporting the
  registration authority as the maker of a device would be true to the
  list and wrong for the reader. Such an address is reported as not in the
  registry, which is what matters: its piece is unassigned, or newer than
  the copy.
- **A group address has no kind.** A multicast or broadcast address names
  no single device, so it is neither `universal` nor `local`. Local network
  discovery reports no device from a row of the neighbour table that holds
  one.
- **One text file.** The copy is small enough to read whole in a few
  milliseconds, a single file is replaced with a single rename, and a
  person can open it.
- **A day between downloads.** The IEEE states no limit. A day is a
  courteous floor for lists that change a little each day; `-force`
  overrides it.
- **No copy means no vendor, not an error.** A scan must not fail for want
  of an optional download. The kind of each address is still reported,
  because it needs no list.
