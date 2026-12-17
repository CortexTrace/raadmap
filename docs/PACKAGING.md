# Installing, checking and building a release

This page is for three readers: a person who installs RaadMap and wants to know what
was put on the machine, a person who wants to check a download before running it, and
the maintainer who builds a release. [README.md](../README.md) has the short form of the
install commands.

The latest release is 0.1.1, and the examples on this page use that number. The last
section records how each install method was tried.

Contents: [What a release holds](#what-a-release-holds) ·
[The two names](#the-two-names) · [Checking a download](#checking-a-download) ·
[What each way of installing puts where](#what-each-way-of-installing-puts-where) ·
[The manual page and the completions](#the-manual-page-and-the-completions) ·
[Building a release](#building-a-release) · [The release key](#the-release-key) ·
[What the maintainer sets up once](#what-the-maintainer-sets-up-once) ·
[The Windows installer, and what signing would add](#the-windows-installer-and-what-signing-would-add) ·
[What was tried, and what was not](#what-was-tried-and-what-was-not)

## What a release holds

| File | For |
|---|---|
| `raadmap_VERSION_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` | Linux on Intel and AMD, and on ARM, 64-bit |
| `raadmap_VERSION_darwin_amd64.tar.gz`, `..._darwin_arm64.tar.gz` | macOS on Intel, and on Apple silicon |
| `raadmap_VERSION_freebsd_amd64.tar.gz` | FreeBSD on Intel and AMD, 64-bit |
| `raadmap_VERSION_windows_amd64.zip`, `..._windows_arm64.zip` | Windows on Intel and AMD, and on ARM, 64-bit |
| `raadmap_VERSION_linux_amd64.deb`, `..._linux_arm64.deb` | Debian, Ubuntu and their relatives |
| `raadmap_VERSION_linux_amd64.rpm`, `..._linux_arm64.rpm` | Fedora and its relatives |
| `SHA256SUMS` | The SHA-256 checksum of every file above |
| `SHA256SUMS.sig` | The signature of the release key over `SHA256SUMS` |

Every archive holds the program, `LICENSE`, `NOTICE`, `README.md`, `THIRD_PARTY.md`, the
manual page (`man/raadmap.1`), the completion scripts (`completions/`) and, under
`licences/`, the licence of every module compiled into the program and of Go itself.
A Windows zip holds two program files, `raadmap.exe` and `raad.exe`.

The program in every archive and package is built without the C library and has no
other file it depends on. Its version is the release's: `raadmap --version` prints it,
the reports are headed with it and the probes send it.

## The two names

The program is installed as `raadmap` and, beside it, under the short name `raad`. They
are one program and take the same command line. On Linux, macOS and FreeBSD `raad` is a
link to `raadmap`. On Windows it is a second program file, because a zip cannot carry a
link and a second file is the one form that behaves the same in the Command Prompt, in
PowerShell and under Scoop.

The short name was chosen by looking for a name nothing else uses, so that installing
RaadMap never replaces another program and nobody is left wondering which one answered.
The search was made on 17 December 2026:

| Name | What was found |
|---|---|
| `rmap` | Taken. The Arch User Repository has a package `rmap` that is itself a network scanner; FreeBSD's ports have `astro/rmap`, which draws images of the Earth; the npm registry has a package `rmap` that installs a command of that name; crates.io has a command-line tool `rmap`; and PyPI has a package `rmap`. |
| `raad` | Free as a command. No file named `raad` is in a program folder of any package of Debian stable or unstable or of Ubuntu 24.04 (their file indexes), no Fedora 43 package provides `/usr/bin/raad`, Homebrew's list of the programs its formulae install has none, and there is no package of that name in Arch, the Arch User Repository, Homebrew, Scoop's main and extras buckets, or any repository Repology follows. Two libraries carry the name and install no command: a Rust crate and a Python package. |

The winget catalogue has no index of the commands its packages install, so for winget
only package names could be searched; none is `raad`.

`install.sh` looks for another program called `raad` before it installs the short name:
in the folder it installs to and in every folder of your PATH. A `raad` that is a link
to RaadMap, straight or through other links as Homebrew keeps them, is RaadMap
and not another program. When it finds one it
leaves that program alone and installs nothing under the short name, neither the link to
the program nor the manual page `raad.1` nor a completion for `raad`, and it says so and
names the program it found. A manual page or a completion for a name that runs another
program would describe the wrong one. The full name always works.

A `.deb` or `.rpm` cannot make this check: a package lists its files and the system's
packaging tool installs them all. Before installing a package on a system that may
have another `raad`, run `command -v raad`; it must print nothing.

## Checking a download

One signature covers a whole release: the release key signs `SHA256SUMS`, and
`SHA256SUMS` lists the checksum of every archive and package. Checking a download is
therefore two steps. First, that the checksum file was signed by the release key.
Second, that the file you downloaded has the checksum that file lists.

The signature is an OpenSSH signature. It is checked with `ssh-keygen`, which is part of
OpenSSH and so of macOS and of nearly every Linux system. On Windows it comes with the
OpenSSH Client, an optional feature of Windows 10 from build 1809, of Windows 11 and of
Windows Server 2019 and later; where `ssh-keygen` is not found, open Start, type
"Optional features" and add OpenSSH Client there
([Microsoft's guide to OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)).
The check needs OpenSSH 8.1 or later, the release that gave `ssh-keygen` the ability to
make and check signatures
([OpenSSH 8.1 release notes](https://www.openssh.com/txt/release-8.1)). `ssh -V` prints
the version a system has. Having the OpenSSH Client is not enough on every Windows:
Windows Server 2019 (build 17763) carries `OpenSSH_for_Windows_7.7p1`, which is too old,
and on it `install.ps1` stops as [When ssh-keygen is too old](#when-ssh-keygen-is-too-old)
describes.

The public half of the release key is in this repository, in
[packaging/release-key/allowed_signers](../packaging/release-key/allowed_signers), in the
form `ssh-keygen` reads. Its fingerprint is
`SHA256:9mGM2gNaMl9aB2G2IvtOfx0kyo7N7b/NWS1XabLB790`, and a successful check prints it.

**On Linux and macOS**, in the folder you downloaded the files into:

```sh
curl -fsSLO https://raw.githubusercontent.com/CortexTrace/raadmap/main/packaging/release-key/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@raadmap -n raadmap-release -s SHA256SUMS.sig < SHA256SUMS
```

Then the checksum, on Linux:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

and on macOS, which has `shasum` in its place:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
```

**On Windows**, in PowerShell, in the folder you downloaded the files into:

```powershell
irm https://raw.githubusercontent.com/CortexTrace/raadmap/main/packaging/release-key/allowed_signers -OutFile allowed_signers
cmd /c "ssh-keygen -Y verify -f allowed_signers -I releases@raadmap -n raadmap-release -s SHA256SUMS.sig < SHA256SUMS"
(Get-FileHash -Algorithm SHA256 raadmap_0.1.1_windows_amd64.zip).Hash -eq (Select-String -Path SHA256SUMS -SimpleMatch raadmap_0.1.1_windows_amd64.zip).Line.Split(' ')[0]
```

The second line is run through `cmd` because PowerShell would change the line endings
of the file on its way to `ssh-keygen`, and the check would then fail for a release
that is sound. The third line works out the checksum of the zip, compares it with the
one `SHA256SUMS` lists for that zip, and prints `True` when they are the same and
`False` when they are not. It makes the comparison for you because `Get-FileHash`
prints a checksum in capital letters and `SHA256SUMS` holds it in small ones; the two
are the same checksum, and PowerShell's `-eq` takes them as equal.

What to expect:

- The signature check prints one line that begins `Good "raadmap-release" signature for
  releases@raadmap` and ends with the fingerprint above. Anything else, and above all
  `Could not verify signature`, means the checksum file is not the one the release key
  signed: do not use the download.
- The checksum check prints the name of your file followed by `OK`, or `True` in
  PowerShell. `FAILED`, or `False`, means the file is not the one that was released.

Both install scripts make the same two checks themselves, in this order, before they
unpack anything, with the public key written into the script. Neither runs or unpacks
what it downloaded until both checks have passed.

### When ssh-keygen is too old

`ssh-keygen` learnt to check signatures in OpenSSH 8.1
([release notes](https://www.openssh.com/txt/release-8.1)). An older one does not know
the `-Y` option and answers it with `unknown option -- Y` (or `illegal option`, or
`invalid option`) and a summary of its usage. `ssh -V` prints the version a system
has.

That answer says nothing about the download: the signature was never looked at. Both
install scripts ask `ssh-keygen` this question before they download anything, and when
it is too old they stop, say so in those words and install nothing. There are two ways
on:

- **Upgrade OpenSSH** to 8.1 or later, and run the install script again. On Windows
  OpenSSH is the optional feature OpenSSH Client, which Microsoft services through
  Windows Update
  ([Microsoft's guide](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)).
- **Check by hand, with the signature checked on another machine.** The signature is
  over `SHA256SUMS` alone, so it can be checked wherever there is an OpenSSH 8.1 or
  later. The steps below are written for systems old enough to need them: they use
  nothing newer than `sha256sum -c`, and `yum` or `rpm` where there is no `dnf`.

  1. On the other machine, download `SHA256SUMS`, `SHA256SUMS.sig` and
     `allowed_signers` and run the `ssh-keygen -Y verify` line above. The line it
     prints must begin `Good "raadmap-release" signature` and end with the release
     key's fingerprint, `SHA256:9mGM2gNaMl9aB2G2IvtOfx0kyo7N7b/NWS1XabLB790`.
  2. Still there, print the checksum of the checksum file itself:

     ```sh
     sha256sum SHA256SUMS
     ```

     On macOS it is `shasum -a 256 SHA256SUMS`, and in PowerShell
     `(Get-FileHash -Algorithm SHA256 SHA256SUMS).Hash`.
  3. On the machine with the old OpenSSH, download the same release's `SHA256SUMS` and
     the archive or package you want, and print the checksum of its copy of
     `SHA256SUMS` in the same way. The two checksums must be the same 64 letters and
     digits. Capitals do not count: PowerShell prints `A` to `F` in capitals and the
     other tools print them small, and it is the same checksum either way. When they
     are the same, that copy is the file the release key signed. To have the machine
     compare for you, give it the checksum the other machine printed. On Linux and
     macOS, with that checksum in place of `CHECKSUM`, pasted in whichever letters it
     was printed (on macOS write `shasum -a 256 -c` after the bar; mind the two spaces
     before `SHA256SUMS`):

     ```sh
     echo "CHECKSUM  SHA256SUMS" | sha256sum -c
     ```

     which must print `SHA256SUMS: OK`. In PowerShell:

     ```powershell
     (Get-FileHash -Algorithm SHA256 SHA256SUMS).Hash -eq 'CHECKSUM'
     ```

     which must print `True`.
  4. Check the archive or the package against that copy of `SHA256SUMS`. On Linux,
     with the name of your own file:

     ```sh
     grep raadmap_0.1.1_linux_amd64.rpm SHA256SUMS | sha256sum -c
     ```

     It must print the file's name followed by `OK`. On macOS put `shasum -a 256 -c`
     after the bar. In PowerShell use the `Get-FileHash` line of
     [Checking a download](#checking-a-download), which prints `True`.
  5. Install it by hand. A package, with the tool your system has:

     ```sh
     sudo apt install ./raadmap_0.1.1_linux_amd64.deb
     sudo dnf install ./raadmap_0.1.1_linux_amd64.rpm
     sudo yum install ./raadmap_0.1.1_linux_amd64.rpm
     sudo rpm -i raadmap_0.1.1_linux_amd64.rpm
     ```

     Run the one line that fits: `apt` on Debian and Ubuntu, `dnf` on Fedora and its
     relatives, `yum` on their older releases that have no `dnf`, and `rpm -i` where
     `yum` cannot reach its repositories, since the package needs nothing else. An
     archive on Linux or macOS is installed by the steps of the plain download in
     [README.md](../README.md), from the `tar` line on. On Windows there is no
     package: unpack the zip into a folder of your own and run the program by its
     path,

     ```powershell
     Expand-Archive raadmap_0.1.1_windows_amd64.zip -DestinationPath "$env:LOCALAPPDATA\Programs\RaadMap"
     & "$env:LOCALAPPDATA\Programs\RaadMap\raadmap.exe" --version
     ```

     These two lines do not put that folder on your PATH, which is the part of the
     work `install.ps1` does; until it is on the PATH, the program runs by its full
     path as in the second line.

## What each way of installing puts where

| Way | Program and short name | Manual page | Completions |
|---|---|---|---|
| `.deb` | `/usr/bin/raadmap`, `/usr/bin/raad` | `/usr/share/man/man1/raadmap.1.gz`, `raad.1.gz` | bash: `/usr/share/bash-completion/completions/`; zsh: `/usr/share/zsh/vendor-completions/`; fish: `/usr/share/fish/vendor_completions.d/` |
| `.rpm` | `/usr/bin/raadmap`, `/usr/bin/raad` | the same | bash and fish as above; zsh: `/usr/share/zsh/site-functions/` |
| Homebrew | `bin/` of the Homebrew prefix | `share/man/man1/` of the prefix | bash, zsh and fish, in the prefix's folders for each |
| `install.sh` | `/usr/local/bin/`, or `~/.local/bin/` with `--user`, or `bin/` under `--prefix` | `share/man/man1/` under the same prefix | bash and zsh: `share/bash-completion/completions/` and `share/zsh/site-functions/` under the same prefix; fish: the folder fish reads (see "Where `install.sh` puts the fish completions" below) |
| Scoop | Scoop's `shims` folder, which Scoop keeps on the PATH | none | the script is in the app's folder, under `completions\` |
| winget | not published: `winget` finds no RaadMap | | |
| `install.ps1` | `Programs\RaadMap` under your local application data, which the script adds to your own PATH | none | `completions\raadmap.ps1` in that folder |
| A plain download, by the steps in [README.md](../README.md) | `/usr/local/bin/raadmap`, and the link `raad` beside it | `/usr/local/share/man/man1/raadmap.1`, and the link `raad.1` | none: the scripts stay in the unpacked `completions` folder (see below) |

The packages also put `LICENSE`, `NOTICE`, `README.md`, `THIRD_PARTY.md` and the
licences of what is compiled in under `/usr/share/doc/raadmap/`.

**Removing it.** `sudo apt remove raadmap`, `sudo dnf remove raadmap`,
`brew uninstall raadmap` and `scoop uninstall raadmap` each remove what they installed,
the folder `/usr/share/doc/raadmap/` of a package included. Each install
script removes what it installed when it is run again with `--uninstall` (`install.sh`,
with the same `--user` or `--prefix` as before) or `-Uninstall` (`install.ps1`). None of
them touches the vulnerability index or the registry copy you may have built, which are
in your cache directory.

**What `install.sh` writes and removes.** The script takes a file under the prefix for
RaadMap's only when it is a plain file, not a link, that carries the line RaadMap writes
at the top of its manual page and completions, which the program holds too. `--uninstall`
removes those files and leaves anything else of the same name, such as a package
manager's link into its own folder or a completion from elsewhere, and names each one it
left. The install leaves such a manual page or completion alone in the same way, and
installs nothing at all when the program's own name under the prefix is taken by
something that is not RaadMap's.

**What `install.ps1` writes into its folder.** The script holds one list of the files
the release zip installs, and uses it both ways: the install copies those files and
the licence papers under `licences`, and `-Uninstall` removes those and nothing else,
then the folder itself when nothing else is left in it. A file of yours in the folder
stays, and so do the folder and its PATH entry. A folder named with `-InstallDir` that
already holds files is used only when it holds an earlier install of RaadMap; to
install beside other files, add `-IntoNonEmptyFolder`, and a file there with the same
name as one of the release's is then replaced. A folder that already holds a folder
named `licences` is refused either way, because the release keeps its licence papers
there and removes them with it. Run as a file, the script takes the switch like this:

```powershell
& .\install.ps1 -InstallDir C:\Tools -IntoNonEmptyFolder
```

**Which release is installed.** With no version named, each install script installs the
latest release; with `--version` (`install.sh`) or `-Version` (`install.ps1`) it installs
that release and no other. The name of each archive carries its version, and the release
key signs the names with the checksums, so a script given a version takes only the
archive of that version from the signed list, and stops without installing when the
release it was handed, from a mirror named with `--from` or `-From` for example, is
another one. Either way, the script prints the version it is about to install before it
installs anything.

**Where `install.sh` puts the fish completions.** Which folders fish reads depends on
how it was built and on the variable `XDG_DATA_DIRS`. The fish of Debian 13 and of
Fedora 43 read `/usr/local/share/fish/vendor_completions.d` only when that variable
names `/usr/local/share`; a desktop session sets it and an ssh session or a console
does not, so a completion put there is found in one terminal and not in the next.
Homebrew's fish on macOS reads that folder without the variable. `install.sh`
therefore asks the fish on the system, with the variable out of the way, which folders
it reads, and prints where each file went:

- When fish reads `share/fish/vendor_completions.d` under RaadMap's own prefix, the
  completions go there. On the systems tried that is so for `--user`, under
  `~/.local/share`, and for the default prefix on macOS.
- Otherwise, for the default prefix, they go to the folder fish keeps for the whole
  system, which is `/etc/fish/completions` on Debian and Fedora. On Linux that folder
  is used when fish is not installed yet, too, so that a fish installed later finds
  them; on macOS and FreeBSD, with no fish to ask, they go under the prefix.
- Otherwise, with `--user`, they go to your own folder of completions, which fish
  names (`~/.config/fish/completions`, usually).
- With `--prefix` the completions stay under the prefix you named, whatever fish
  reads. Such a prefix is your choice of place, and nothing is written outside it.

`--uninstall` looks in each of those folders and removes RaadMap's files from them.

**Completions after a plain download.** Copy the scripts from the unpacked
`completions` folder to where each shell looks. bash and zsh:

```sh
sudo install -d /usr/local/share/bash-completion/completions /usr/local/share/zsh/site-functions
sudo install -m 644 completions/raadmap.bash /usr/local/share/bash-completion/completions/raadmap
sudo install -m 644 completions/_raadmap /usr/local/share/zsh/site-functions/_raadmap
```

fish, into your own folder of completions, which fish reads on every system and in
every kind of session:

```sh
mkdir -p ~/.config/fish/completions
cp completions/raadmap.fish ~/.config/fish/completions/
```

and, where you also linked the short name:

```sh
sudo ln -s raadmap /usr/local/share/bash-completion/completions/raad
cp completions/raad.fish ~/.config/fish/completions/
```

**How `install.ps1` changes your PATH.** Windows keeps a user's own PATH in the
registry, as text in which a name between percent signs, such as `%USERPROFILE%`, is
filled in each time a program starts. The script reads that text as it is written, adds
its folder at the end and writes it back as an expandable string (`REG_EXPAND_SZ`), the
kind of value in which Windows fills such names in, whichever kind it was read as. Every
entry you had is therefore kept exactly as it was, names included, and a name goes on
being filled in. It adds nothing when the folder is
already there, and `-Uninstall` takes out that one entry and leaves the rest.

**PowerShell has no system folder for completions.** To have completion with the Tab key
there, load the script from your profile. The lines below are for an install made by
`install.ps1` into its usual folder, and `install.ps1` prints the line for the folder it
used when the install ends. After `scoop install raadmap` the script is not in that
folder but in Scoop's folder for the app, which `scoop prefix raadmap` prints: put the
path it prints, followed by `\completions\raadmap.ps1`, in the second line instead, or
PowerShell will report a missing file each time it starts. A new Windows account has no
profile file yet, nor the folder it belongs in, so make the folder first and then add
the line:

```powershell
New-Item -Force -ItemType Directory (Split-Path $PROFILE)
Add-Content $PROFILE '. "$env:LOCALAPPDATA\Programs\RaadMap\completions\raadmap.ps1"'
```

The first line makes the folder when it is missing and changes nothing when it is
there. The second makes the profile file when there is none and adds to it when there
is one. Do not make the file itself with `New-Item -Force`: on a profile that already
exists, that would empty it.

**zsh under `~/.local`.** zsh reads `/usr/local/share/zsh/site-functions` by itself, and
not the folder under `~/.local`. After `install.sh --user`, add that folder to `fpath`
in `~/.zshrc`, before the line that calls `compinit`.

## The manual page and the completions

The manual page `raadmap(1)` and the completion scripts for bash, zsh, fish and
PowerShell are generated from the same option table the program's parser reads, the
one the generated parts of [REFERENCE.md](REFERENCE.md) come from. They are never
written by hand, so neither can describe an option the program does not have.

The program prints them itself:

```sh
raadmap man
raadmap completion bash
raadmap completion zsh
raadmap completion fish
raadmap completion powershell
```

`man` and `completion` are commands only as the first word of the command line, like
`vuln` and `vendor`. The help text does not list them: a package has already installed
what they print.

Copies are kept in the repository, because the archives and packages carry them as
files: `packaging/man/raadmap.1` and `packaging/completions/`. Two tests hold the
copies to the option table, and fail when an option is added, renamed or described anew
without the copies following. After such a change, rewrite them:

```sh
RAADMAP_UPDATE_PACKAGING=1 go test ./internal/manual ./internal/completion
```

The page and the scripts carry no version and no date, so the same source tree always
gives the same files.

## Building a release

A release is built by [GoReleaser](https://goreleaser.com) from
[.goreleaser.yaml](../.goreleaser.yaml). GoReleaser is a build tool: nothing of it is
in the program.

| Tool | Version | Licence | Used for |
|---|---|---|---|
| GoReleaser | 2.20.6 | MIT | Building every program, archive, package and manifest |
| nFPM, inside GoReleaser | 2.49.1 | MIT | The `.deb` and `.rpm` packages |
| OpenSSH `ssh-keygen` | 8.1 or later | BSD | Signing the checksum file |

Install that version of GoReleaser, and no other:

```sh
go install github.com/goreleaser/goreleaser/v2@v2.20.6
```

Go downloads the newer Go toolchain that version of GoReleaser is built with, by
itself. The programs of the release are still built with the Go on your PATH, which
must be the one `go.mod` names.

**Try it without publishing anything.** A snapshot builds everything into `dist/` from
the tree as it stands, tagged or not, and uploads nothing:

```sh
goreleaser release --snapshot --clean --parallelism 1 --skip=sign
```

Leave `--skip=sign` out, and name the private key, to sign the snapshot as well:

```sh
export RAADMAP_SIGNING_KEY=/path/to/the/private/key
goreleaser release --snapshot --clean --parallelism 1
```

**Build a release.** From a clean checkout of the tag:

```sh
export RAADMAP_SIGNING_KEY=/path/to/the/private/key
goreleaser release --clean --parallelism 1 --skip=publish
```

`--skip=publish` builds and signs and uploads nothing, so the maintainer reads `dist/`
before anything leaves the machine. `--parallelism 1` builds one program at a time, in
the order of the configuration; built side by side, the two program files of a Windows
zip are packed in whichever order they finish, and the same commit would then give
zips with different checksums. What GoReleaser does, in order:

1. Runs `packaging/prepare.sh`, which gathers the licence of every module compiled into
   the program (asked of Go, never listed by hand) and of Go itself under
   `build/licences/`, and compresses the manual page for the packages.
2. Runs the two tests that hold the kept manual page and completions to the option
   table, and stops when they are out of date.
3. Builds the program for each system with `CGO_ENABLED=0` and `-trimpath`, and stamps
   the version of the tag into it. `Version` in `internal/probe/catalogue.go` is what a
   build from the source tree reports; a release build replaces it through the linker,
   so that `--version`, the reports and the probes all carry the tag's version.
4. Writes the archives, with every file given the time of the commit and no owner's
   name, so that the same commit gives the same archives.
5. Writes the `.deb` and `.rpm` packages, with the same times.
6. Writes `SHA256SUMS` and signs it with the release key.
7. Writes the Homebrew formula, the Scoop manifest and the winget manifests into
   `dist/homebrew/`, `dist/scoop/` and `dist/winget/`. It pushes none of them, and
   the winget manifests are not submitted anywhere (see
   [What the maintainer sets up once](#what-the-maintainer-sets-up-once)).

The files under `packaging/homebrew/`, `packaging/scoop/` and `packaging/winget/` are
what a snapshot build wrote, kept so that a reader can see their shape. Their version,
addresses and checksums are a snapshot's. The ones to publish are those a release build
writes into `dist/`.

GoReleaser reports its `brews` section as deprecated in favour of one that writes a
Homebrew cask. RaadMap keeps the formula on purpose. A cask is for macOS alone, and
macOS marks what a cask installs as downloaded, so a program that is not signed and
notarised is stopped on its first run. A formula serves Linux as well and is
installed without that mark. The section is still served by the pinned version; revisit
it before moving to a GoReleaser that drops it.

## The release key

The release key is an Ed25519 key pair made with `ssh-keygen` for this one purpose. It
signs nothing but the checksum file of a release, under the signature namespace
`raadmap-release`, so a signature made for a release cannot pass as a signature over
anything else.

- The public half is in `packaging/release-key/`: `raadmap-release.pub` as `ssh-keygen`
  wrote it, and `allowed_signers` in the form the check reads. The same key is written
  into `install.sh` and `install.ps1`.
- The private half is never in the repository. The maintainer keeps it outside every
  checkout, readable by the maintainer's own account alone, and names its path in
  `RAADMAP_SIGNING_KEY` when a release is built.
- If the key ever has to be replaced, the two files and the two scripts change in one
  commit, and the release notes of the next release say so and give the new
  fingerprint.

## What the maintainer sets up once

None of this exists yet, and nothing in this repository creates it.

- **A Homebrew tap**: the repository `https://github.com/CortexTrace/homebrew-tap`.
  After each release, copy `dist/homebrew/Formula/raadmap.rb` into its `Formula/` folder.
  `brew install cortextrace/tap/raadmap` then works; Homebrew writes the name of a tap
  in lower case and finds the repository whatever its capitals.
- **A Scoop bucket**: the repository `https://github.com/CortexTrace/scoop-bucket`.
  After each release, copy `dist/scoop/raadmap.json` into it.
- **winget**: nothing. RaadMap is distributed through GitHub alone, and nothing is
  submitted to winget or to any other catalogue. Each build writes the winget manifests
  into `dist/winget/`, and they are not sent anywhere.
- **The release itself**: upload every archive and package, `SHA256SUMS` and
  `SHA256SUMS.sig` to the release of the tag. The install scripts, Homebrew and Scoop
  download from there.
- **The install scripts** are read from the `main` branch of this repository, so they
  are published by publishing the repository.
- **A copy of the private key**, kept somewhere safe and apart from the machine that
  builds releases. A release cannot be signed without it.

There is no apt or dnf repository. The `.deb` and `.rpm` are downloaded from the
release and installed from the file, which lets `apt` and `dnf` resolve, record and
later remove them like any other package. Hosting a repository, with a key of its own
for the package lists, is a later step.

## The Windows installer, and what signing would add

For a person on Windows who does not use Scoop, RaadMap offers the zip
together with `install.ps1`, a script that installs for the current user and adds the
folder to that user's PATH. The other choice that was weighed is an MSI installer.

| Choice | What it needs | Licence check |
|---|---|---|
| Zip and `install.ps1` (chosen) | Nothing but the release and PowerShell, which Windows has | The script is RaadMap's own, under the Apache License 2.0. No other toolset is involved, so nothing else's terms attach to what is shipped |
| MSI built with the WiX Toolset | A Windows machine or a further tool to build it on, and administrator rights to install it | WiX is under the Microsoft Reciprocal License, which does not reach the installers it builds. Its project now asks organisations that earn money with it to pay a maintenance fee for its binary releases. GoReleaser builds an MSI only in its paid edition |

The script was chosen for three reasons. It checks the signature and the checksum
before it installs, which an MSI that is not signed cannot do for itself. It needs no
administrator rights and changes nothing outside the user's own folder and PATH. And an
MSI that is not signed with a code-signing certificate draws the same warning from
Windows as any other unsigned download, so it would add a build step and no trust.

**Installing without a download warning.** On Windows, install with `install.ps1` or
Scoop; on macOS, with Homebrew or `install.sh`. A program installed these ways is not
marked as downloaded from the internet, so the system runs it without a prompt. The
release key signs the checksum file, which proves the files are the ones published.

## What was tried, and what was not

Tried, on 17 December 2026, on a snapshot build of the source tree:

- Every archive, package and manifest was built and read; the signature over the
  checksum file was checked with `ssh-keygen` as a user would. Three builds of one
  commit, one after another on one machine, gave the same checksum for every archive
  and package.
- The `.deb` was installed in a Debian 13 container and the `.rpm` in a Fedora 43
  container. In both, `raadmap --version` and `raad --version` ran from the PATH, the
  manual was found under both names, and bash, zsh and fish completed both names.
- `install.sh` was run in a Debian 13 container against release files served on the
  loopback address: it installed a sound release; refused an archive that had been
  changed; refused a changed archive whose checksum line had been rewritten to match,
  because the signature no longer held; refused to go on with no `ssh-keygen`; and
  removed what it installed. It was also run on macOS into a temporary prefix.
- `install.sh` beside another program called `raad`, on macOS and in the Debian
  container: with that program in the folder installed into, and with it elsewhere on
  the PATH, the script left it alone, installed nothing under the short name and said
  so. A `raad` that leads to RaadMap through two links, as Homebrew keeps it, was
  taken for RaadMap. With an `ssh-keygen` that does not know `-Y`, both install
  scripts said it was too old and how to go on, and installed nothing.
- fish, in a new login shell with an empty environment, so with no `XDG_DATA_DIRS`,
  completed `raadmap --vers` and `raad --vers`: in the Debian 13 container (fish 4.0.2)
  and the Fedora 43 container (fish 4.2.0) after the package, after `install.sh` with
  its default prefix as an ordinary user with `sudo`, with fish installed before the
  script and after it, after `install.sh --user`, and after the plain download's
  copy into `~/.config/fish/completions`; and on macOS 15 with Homebrew's fish 4.9.3
  after `install.sh --user` and after the plain download's copy. Each removal left no
  completion behind. `install.sh` asks fish with `XDG_DATA_DIRS` taken out of the
  way, and its kept test holds that: an install from a session that sets the variable
  puts the completions where fish reads in every session, and a removal after fish's
  answer has changed still finds them.
- The plain download was followed step by step in a Debian 13 container as an ordinary
  user with `sudo`, from the downloads to `raadmap --version`, `raad --version` and
  `man raadmap`.
- "When ssh-keygen is too old" was followed with two machines: a Debian 13 container
  checked the signature, and a CentOS 7 container, whose OpenSSH is 7.4 and whose
  `sha256sum` knows no `--ignore-missing`, did the rest as an ordinary user with
  `sudo`: `install.sh` said the `ssh-keygen` was too old, the checksum of
  `SHA256SUMS` compared as `OK` against the one the other machine printed, pasted in
  the capitals PowerShell prints, and as `FAILED` against a changed one; the package
  and the archive each compared as `OK`; and the package was installed with `yum` and
  again with `rpm -i`, and the archive by the plain download's steps.
- `install.ps1` and the PowerShell completion were run in PowerShell 7.4 on Linux: the
  same sound release and the same two changed ones, with the same results, and the
  completion of both names. The script's change to the user's PATH was run there too,
  against a table in memory standing where the registry would be: entries written with
  `%NAME%` came back as they were written. Run through `Invoke-Expression`, the script
  left none of its names or functions in the session, and the session's own variables
  of the same names as its options kept their values and took any value afterwards.
  The PowerShell lines of
  [Checking a download](#checking-a-download) and of "When ssh-keygen is too old"
  were run there as well: the comparison printed `True` for a sound zip and `False`
  for a changed one, and `Expand-Archive` unpacked both program files.

These last tests are kept, and are run again after any change to an install script:

```sh
sh packaging/test/install_sh_test.sh dist
pwsh -NoProfile -File packaging/test/install_ps1_test.ps1
```

The first takes the folder of a signed snapshot build. Without it, and for the tests
that need releases of particular versions, it builds a release of its own, with a
stand-in program, signs it with a key made for the run and thrown away after it, and
installs and removes it with a copy of `install.sh` that differs only in the release
key. The second does the same with a copy of `install.ps1`. Those tests need an
`ssh-keygen` that signs, and are skipped without one.

Tried on Windows, on 17 December 2026, with the Windows Intel and AMD zip of a snapshot
built from commit `b37b8ff` by GoReleaser 2.20.6 (the release binary from GoReleaser's
GitHub release page, checked against that release's `checksums.txt`) with signing
skipped. The machine was Windows Server 2019 Datacenter Evaluation, version 10.0.17763,
64-bit, with Windows PowerShell 5.1.17763.2931, in a lab virtual machine. Every command
ran as the machine's own LocalSystem account, whose user PATH is a real
`HKEY_CURRENT_USER\Environment` value and already held an entry written with
`%USERPROFILE%`. The zip's SHA-256 inside the machine matched `SHA256SUMS`, and the
`Get-FileHash` line of [Checking a download](#checking-a-download) printed `True`.

- The built-in `ssh-keygen` is `OpenSSH_for_Windows_7.7p1`, which answers `-Y` with
  `unknown option -- Y`. `install.ps1`, unchanged, took that as too old: it printed the
  explanation of [When ssh-keygen is too old](#when-ssh-keygen-is-too-old), named the
  version found, gave both ways on and the release key's fingerprint, and installed
  nothing.
- With Microsoft's portable OpenSSH 10.4p1 (`OpenSSH-Win64.zip` of the Win32-OpenSSH
  release `10.4.0.0p1-Preview` on GitHub, checked against the SHA-256 GitHub lists for
  it) first on that one process's PATH, and the snapshot's `SHA256SUMS` signed with a
  throwaway key: `install.ps1` unchanged refused the release as not signed by the
  release key (`Could not verify signature.`). A copy of the script differing only in
  `$ReleaseKey`, set to the throwaway key's public half, refused a zip changed by one
  byte, naming both checksums, and installed the sound zip into
  `Programs\RaadMap` under the account's local application data. It printed
  `Installed: raadmap 0.0.1-snapshot`.
- `reg query HKCU\Environment /v Path` showed the PATH stored as `REG_EXPAND_SZ`, the
  `%USERPROFILE%` entry kept as it was written and the folder added at the end.
- A process started from the guest agent's service did not see the new PATH, because a
  service keeps the environment it started with. A new PowerShell started by Task
  Scheduler as the same account, whose environment is built from the registry as a new
  terminal's is, found `raadmap` and `raad` in the new folder, and had the
  `%USERPROFILE%` entry filled in. A terminal opened from Explorer by a signed-in user
  was not tried.
- In that new PowerShell, found through the PATH: `raadmap --version` and
  `raad --version` printed `raadmap 0.0.1-snapshot`; `raadmap -h` printed its 584
  lines; `raadmap --iflist` listed the machine's two interfaces and sixteen routes;
  `raadmap -sL 127.0.0.1` and `raad -sL 127.0.0.0/30` listed the addresses and said
  nothing was sent. Each ended with status 0. No scan was run.
- The PowerShell completion, loaded in Windows PowerShell 5.1, completed
  `raadmap --vers`, `raad --ifl` and `raadmap v`.
- `install.ps1 -Uninstall` removed the folder and took the entry off the PATH, which
  stayed `REG_EXPAND_SZ` with `%USERPROFILE%` as written; run again, it said there was
  nothing to delete. That run found two things it did not put back, both fixed since
  and covered by `packaging/test/install_ps1_test.ps1`: a
  `;` that ended the PATH (the install now keeps one after its folder, and the
  removal takes out its entry alone, so the PATH is given back exactly), and the
  folder `Programs` the install made under the local application data, which the
  removal now takes away when the default folder was used and nothing else is in it.
  `raadmap --iflist` showed the loopback interface's MTU as `-1`, the value Windows
  gives for no limit; it is now written as no value.

On macOS (Apple silicon, 17 December 2026), `install.sh` was run with its default
prefix against a snapshot signed with the release key itself, from a folder on the
machine (`--from file://...`). It verified the signature and the checksum, asked for
administrator rights through `sudo`, and installed `raadmap` and `raad`, the manual
pages and the bash, zsh and fish completions under `/usr/local`; both names printed
their version. `--uninstall` removed every file it had listed. `man raadmap` found no
page in that run's terminal, because the terminal application set its own `MANPATH`
without the system folders; `manpath` in an ordinary terminal lists
`/usr/local/share/man`, where the page was installed. The signature of that snapshot
also checked with the README's `ssh-keygen -Y verify` line and `allowed_signers`.

Tried on Windows again, on 18 December 2026, with `install.ps1` as changed for 0.1.1
(commit `06155db`) and the Windows Intel and AMD zip of a snapshot signed with the release
key itself, served over HTTP to the same lab machine, now at version 10.0.17763.3650 with
Windows PowerShell 5.1.17763.2931. Every command ran as LocalSystem in `powershell.exe`,
with Microsoft's portable OpenSSH 10.4p1 first on that process's PATH. All 50 checks held.

- Into a new folder the script checked the signature against the release key and the zip
  against its signed checksum, printed `The release is RaadMap 0.0.1-snapshot.` before it
  installed anything, and `raadmap --version` and `raad --version` then ran. Run again
  over that install, it installed again.
- With `-Version 0.0.1-snapshot` it installed. With `-Version 0.1.1` against the same
  release it refused, saying the release is not version 0.1.1, made no folder, and left an
  existing install unchanged file by file.
- A folder holding someone else's files was refused and left as it was; with
  `-IntoNonEmptyFolder` RaadMap was installed beside them; a folder holding a `licences`
  folder was refused even with the switch.
- `-Uninstall` removed the clean install and its folder. From the shared folder it removed
  RaadMap's files alone and kept the other files, the folder and its PATH entry; run again
  once those files were gone, it took the entry off the PATH.
- The user PATH, `REG_EXPAND_SZ` with an entry written with `%USERPROFILE%` and a closing
  `;`, came back after every removal exactly as before: `reg export` of
  `HKEY_CURRENT_USER\Environment` gave the same bytes.
- A junction and a directory symbolic link inside `licences` were left in place, and so
  was what they led to. A junction put in place of the `man` folder was not passed over:
  the removal deleted the `raadmap.1` it led to, and left the other file beside it,
  because a file on the release's list was removed through a link in the folders above
  it. Fixed the same day: install and uninstall now check every folder between the
  install folder and each file on the list, an install that would write through a link is
  refused before anything is copied, and an uninstall leaves such a file and names it
  (`packaging/test/install_ps1_test.ps1`, "installing through a linked folder is
  refused").
- `packaging/test/install_ps1_test.ps1` under Windows PowerShell 5.1 passed its 21 tests
  of the PATH and then stopped. It is written for a system other than Windows: it calls
  `chmod`, hands `ssh-keygen` an empty argument that Windows PowerShell 5.1 drops, and
  installs a stand-in program that Windows will not run; and on Windows its tests of the
  folder change the real user PATH.

Not tried, and to be tried before the first release:

- On Windows: the built-in `ssh-keygen` of Windows 10, Windows 11 or Windows Server 2022,
  of which only Server 2019's 7.7p1 was seen; the install of an ordinary signed-in user
  and a terminal opened from Explorer after it; `irm | iex` from the published address;
  PowerShell 7 on Windows; Scoop; and the Windows ARM zip.
- The Homebrew formula, the Scoop manifest and the winget manifests were generated and
  read, and the formula's Ruby was parsed. None was installed from, because the tap,
  the bucket and the release they point to did not exist at the time, and nothing has
  been submitted to winget.
- The FreeBSD archive was built and not run.
