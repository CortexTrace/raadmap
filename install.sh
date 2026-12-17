#!/bin/sh
# Installs RaadMap on Linux, macOS and FreeBSD from a published release.
#
#   curl -fsSL https://raw.githubusercontent.com/CortexTrace/raadmap/main/install.sh | sh
#
# It downloads the release's checksum file, its signature and the archive
# for this system; checks the signature against the release key written
# below and the archive against the signed checksums; and only then unpacks
# and installs. Nothing that was downloaded is run or unpacked before both
# checks have passed. docs/PACKAGING.md describes every step.
#
# Options (after "sh -s --" when the script is piped):
#   --user           install under ~/.local, with no administrator rights
#   --prefix DIR     install under DIR (default /usr/local)
#   --version X.Y.Z  install that release (default: the latest)
#   --from URL       take the release files from URL: a mirror, or a folder
#                    written as file:///path (they are verified all the same);
#                    with --version, they must be that release
#   --uninstall      remove what this script installed under the prefix;
#                    a file there that is not RaadMap's is left alone
#   -h, --help       print this text
set -eu

PROGRAM=raadmap
SHORT_NAME=raad
REPOSITORY=https://github.com/CortexTrace/raadmap

# The release key. A release is signed with its private half; this is the
# public half, the same line as packaging/release-key/raadmap-release.pub.
SIGNER=releases@raadmap
SIGNATURE_NAMESPACE=raadmap-release
RELEASE_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILgdHsgs3HfIjN0eshQWLVvQScpvPN85nK3lRqkQPLFD"
# The fingerprint of that key, as "ssh-keygen -l" prints it. It is only
# ever shown to the reader, for a check made by hand.
RELEASE_KEY_FINGERPRINT=SHA256:9mGM2gNaMl9aB2G2IvtOfx0kyo7N7b/NWS1XabLB790

CHECKSUMS=SHA256SUMS
SIGNATURE=SHA256SUMS.sig

say() {
    printf '%s\n' "$*"
}

die() {
    printf 'install: %s\n' "$*" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null 2>&1
}

usage() {
    cat <<'USAGE'
Installs RaadMap from a published release, after checking the release's
signature and the archive's checksum.

  --user           install under ~/.local, with no administrator rights
  --prefix DIR     install under DIR (default /usr/local)
  --version X.Y.Z  install that release (default: the latest)
  --from URL       take the release files from URL: a mirror, or a folder
                   written as file:///path (they are verified all the same);
                   with --version, they must be that release
  --uninstall      remove what this script installed under the prefix;
                   a file there that is not RaadMap's is left alone
  -h, --help       print this text
USAGE
}

# fetch URL FILE downloads URL into FILE. A file:// address is copied.
fetch() {
    case "$1" in
        file://*)
            cp "${1#file://}" "$2" || die "cannot read ${1#file://}" ;;
        *)
            if have curl; then
                curl -fsSL --retry 2 -o "$2" "$1" || die "cannot download $1"
            elif have wget; then
                wget -q -O "$2" "$1" || die "cannot download $1"
            else
                die "curl or wget is needed to download the release"
            fi ;;
    esac
}

# sha256_of FILE prints the SHA-256 checksum of FILE in hexadecimal.
sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    elif have sha256; then
        sha256 -q "$1"
    else
        die "sha256sum, shasum or sha256 is needed to check the download"
    fi
}

# system_name prints the release's word for this operating system.
system_name() {
    case "$(uname -s)" in
        Linux) say linux ;;
        Darwin) say darwin ;;
        FreeBSD) say freebsd ;;
        *) die "there is no release for $(uname -s); build from source instead (see README.md)" ;;
    esac
}

# machine_name prints the release's word for this processor.
machine_name() {
    case "$(uname -m)" in
        x86_64 | amd64) say amd64 ;;
        aarch64 | arm64) say arm64 ;;
        *) die "there is no release for $(uname -m) processors; build from source instead (see README.md)" ;;
    esac
}

# nearest_existing DIR prints DIR, or the closest folder above it that
# exists.
nearest_existing() {
    dir=$1
    while [ ! -d "$dir" ]; do
        dir=$(dirname "$dir")
    done
    say "$dir"
}

# can_write DIR reports whether this user can write DIR, or, when it does
# not exist yet, the closest folder above it that does.
can_write() {
    [ "$(id -u)" -eq 0 ] || [ -w "$(nearest_existing "$1")" ]
}

# choose_sudo sets SUDO to "sudo" when the prefix cannot be written by
# this user, and to nothing when it can.
choose_sudo() {
    SUDO=
    if can_write "$PREFIX"; then
        return
    fi
    have sudo || die "$PREFIX is not writable and there is no sudo; run again with --user to install under ~/.local"
    say "Administrator rights are needed to write under $PREFIX; sudo may ask for your password."
    SUDO=sudo
}

# is_our_link FILE reports whether FILE is a link this script made: a
# symbolic link that points at TARGET.
is_our_link() {
    [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]
}

# MOST_LINKS is how many links in a row are followed before giving up, so
# that links which point at each other cannot hold the script for ever.
MOST_LINKS=16

# end_of_links FILE prints the file a symbolic link leads to in the end,
# through every link on the way. A packaging tool often keeps a link to
# a link: Homebrew's bin/raad points into its Cellar, at a second link
# that points at the program.
end_of_links() {
    file=$1
    followed=0
    while [ -L "$file" ] && [ "$followed" -lt "$MOST_LINKS" ]; do
        target=$(readlink "$file")
        case "$target" in
            /*) file=$target ;;
            *) file=$(dirname "$file")/$target ;;
        esac
        followed=$((followed + 1))
    done
    say "$file"
}

# is_raadmap FILE reports whether FILE is RaadMap under its short name: a
# symbolic link that leads, in the end, to a file named as the program
# is. Nothing is run to find out.
is_raadmap() {
    [ -L "$1" ] && [ "$(basename "$(end_of_links "$1")")" = "$PROGRAM" ]
}

# other_short_name prints the path of a program called by the short name
# that is not RaadMap: the one in the folder being installed into, or the
# first one in any folder of the PATH. It prints nothing when there is
# none.
other_short_name() {
    if [ -e "$BIN_DIR/$SHORT_NAME" ] || [ -L "$BIN_DIR/$SHORT_NAME" ]; then
        if ! is_raadmap "$BIN_DIR/$SHORT_NAME"; then
            say "$BIN_DIR/$SHORT_NAME"
            return
        fi
    fi
    old_ifs=$IFS
    IFS=:
    # The PATH is split at its colons only, and no file name is expanded.
    set -f
    for dir in $PATH; do
        candidate=${dir:-.}/$SHORT_NAME
        if [ -f "$candidate" ] && [ -x "$candidate" ] && ! is_raadmap "$candidate"; then
            say "$candidate"
            break
        fi
    done
    set +f
    IFS=$old_ifs
}

# link_short_name DIR TARGET NAME makes DIR/NAME a link to TARGET, unless
# something else is already there under that name, which is left alone.
link_short_name() {
    if [ -e "$1/$3" ] || [ -L "$1/$3" ]; then
        if ! is_our_link "$1/$3" "$2"; then
            say "  left alone: $1/$3 already exists and is not RaadMap's"
            return
        fi
    fi
    $SUDO ln -sf "$2" "$1/$3"
    say "  $1/$3 -> $2"
}

# put MODE FROM TO installs one file.
put() {
    $SUDO install -m "$1" "$2" "$3"
    say "  $3"
}

# put_ours MODE FROM TO installs one file, and leaves alone a file of that
# name that is not RaadMap's.
put_ours() {
    if ! is_free "$3"; then
        say "  left alone: $3 already exists and is not RaadMap's"
        return
    fi
    put "$@"
}

# The folders everything goes to, under the prefix. The folder of the
# fish completions is the one exception: see set_fish_folder.
set_folders() {
    BIN_DIR=$PREFIX/bin
    MAN_DIR=$PREFIX/share/man/man1
    BASH_DIR=$PREFIX/share/bash-completion/completions
    ZSH_DIR=$PREFIX/share/zsh/site-functions
    set_fish_folder
}

# The folder of completions that fish reads for every user of a Linux
# system where fish came from the system's packages.
LINUX_FISH_DIR=/etc/fish/completions

# ask_fish prints what the fish on this system says of its completion
# folders, when there is one: a line "reads DIR" for each folder it looks
# in, a line "system DIR" for the folder it keeps for the whole system and
# a line "own DIR" for the user's own. XDG_DATA_DIRS is taken out of the
# way first, because a desktop session sets it and an ssh session or a
# console does not, and a completion must be found in all of them.
ask_fish() {
    have fish || return 0
    # The dollar signs below are fish's own, so the text is quoted whole.
    # shellcheck disable=SC2016
    (
        unset XDG_DATA_DIRS
        fish -c 'printf "reads %s\n" $fish_complete_path
printf "system %s\n" $__fish_sysconf_dir/completions
printf "own %s\n" $__fish_config_dir/completions' 2>/dev/null </dev/null
    ) || true
}

# fish_answer WORD prints the folders of the lines of FISH_SAYS that begin
# with WORD.
fish_answer() {
    printf '%s\n' "$FISH_SAYS" | sed -n "s/^$1 //p"
}

# set_fish_folder sets FISH_DIR, the folder the fish completions go to,
# and FISH_DIRS, every folder an earlier run may have put them in, which
# is where --uninstall looks.
#
# Which folders fish reads depends on how it was built: the fish of Debian
# and of Fedora read share/fish/vendor_completions.d under /usr/local only
# when XDG_DATA_DIRS names /usr/local/share. So the folder under RaadMap's
# own prefix is used when the fish on this system says it reads it, and
# when the prefix was named with --prefix, which is then kept to. Otherwise
# the completions go where fish does read: with --user the user's own
# folder, and for the whole system the folder fish keeps for that, which
# is /etc/fish/completions on Linux.
set_fish_folder() {
    under_prefix=$PREFIX/share/fish/vendor_completions.d
    FISH_SAYS=$(ask_fish)
    system_dir=$(fish_answer system | head -n 1)
    own_dir=$(fish_answer own | head -n 1)
    FISH_DIR=$under_prefix
    FISH_DIRS=$under_prefix
    case "$WHERE" in
        user)
            FISH_DIRS="$FISH_DIRS${own_dir:+:$own_dir}"
            ;;
        system)
            if [ "$(uname -s)" = Linux ]; then
                FISH_DIR=$LINUX_FISH_DIR
                FISH_DIRS="$FISH_DIRS:$LINUX_FISH_DIR"
            fi
            FISH_DIRS="$FISH_DIRS${system_dir:+:$system_dir}"
            ;;
        *) return ;;
    esac
    [ -n "$FISH_SAYS" ] || return 0
    if fish_reads "$under_prefix"; then
        FISH_DIR=$under_prefix
    elif [ "$WHERE" = user ] && fish_reads "$own_dir"; then
        FISH_DIR=$own_dir
    elif [ "$WHERE" = system ] && fish_reads "$system_dir"; then
        FISH_DIR=$system_dir
    fi
}

# fish_reads DIR reports whether the fish on this system said it looks for
# completions in DIR.
fish_reads() {
    [ -n "$1" ] && fish_answer reads | grep -qxF "$1"
}

# choose_fish_sudo sets FISH_SUDO as choose_sudo sets SUDO, for the folder
# of the fish completions, which may lie outside the prefix and belong to
# someone else. It fails when the folder cannot be written at all.
choose_fish_sudo() {
    FISH_SUDO=
    if can_write "$FISH_DIR"; then
        return
    fi
    have sudo || return 1
    FISH_SUDO=sudo
}

# in_fish_folder COMMAND... runs a command of this script with the rights
# the folder of the fish completions needs.
in_fish_folder() {
    prefix_sudo=$SUDO
    SUDO=$FISH_SUDO
    "$@"
    SUDO=$prefix_sudo
}

# OWN_MARK is the words at the top of every file RaadMap writes from its
# option table: the manual page and the completions. The program holds
# them in order to write those files.
OWN_MARK="Generated from RaadMap's option table by"

# is_ours FILE reports whether FILE is one this script installs: a plain
# file, not a link, that carries OWN_MARK. A package manager's link into
# its own folder, or a file of the same name from elsewhere, is not.
is_ours() {
    [ ! -L "$1" ] && [ -f "$1" ] && LC_ALL=C grep -q "$OWN_MARK" "$1"
}

# is_free FILE reports whether FILE may be written: nothing is there yet,
# or what is there is RaadMap's.
is_free() {
    { [ ! -e "$1" ] && [ ! -L "$1" ]; } || is_ours "$1"
}

# install_fish FROM NAME... installs the fish completion of each name
# from the unpacked archive, and leaves alone a file of that name that is
# not RaadMap's.
install_fish() {
    completions=$1
    shift
    if ! choose_fish_sudo; then
        say "  left out: the fish completions, because $FISH_DIR cannot be written and there is no sudo"
        return
    fi
    in_fish_folder install_fish_files "$completions" "$@"
}

install_fish_files() {
    completions=$1
    shift
    $SUDO install -d "$FISH_DIR"
    for name in "$@"; do
        put_ours 644 "$completions/$name.fish" "$FISH_DIR/$name.fish"
    done
}

# remove_fish NAME... removes the fish completion of each name from every
# folder a run of this script may have put it in, where it is RaadMap's.
remove_fish() {
    old_ifs=$IFS
    IFS=:
    set -f
    for folder in $FISH_DIRS; do
        IFS=$old_ifs
        for name in "$@"; do
            if ! is_ours "$folder/$name.fish"; then
                is_free "$folder/$name.fish" || say "  left alone: $folder/$name.fish is not RaadMap's"
                continue
            fi
            FISH_SUDO=
            if ! can_write "$folder"; then
                have sudo || continue
                FISH_SUDO=sudo
            fi
            in_fish_folder remove_file "$folder/$name.fish"
        done
    done
    set +f
    IFS=$old_ifs
}

# openssh_version prints what this system's OpenSSH says its version is,
# or nothing when it cannot be asked.
openssh_version() {
    if have ssh; then
        ssh -V 2>&1 | head -n 1
    fi
}

# need_signature_check stops the script, before anything is downloaded,
# when this system cannot check an OpenSSH signature: there is no
# ssh-keygen, or it is older than OpenSSH 8.1, the first to know the -Y
# option. An ssh-keygen that old answers -Y with the complaint of an option
# it does not know; a newer one complains of what is missing after it.
need_signature_check() {
    have ssh-keygen || die "ssh-keygen (OpenSSH 8.1 or later) is needed to check the release's signature; install your system's OpenSSH client and run again"
    answer=$(ssh-keygen -Y verify 2>&1 </dev/null) || true
    case "$answer" in
        *"option -- Y"* | *"option -- 'Y'"*) ;;
        *) return ;;
    esac
    version=$(openssh_version)
    cat >&2 <<TOO_OLD
install: this system's ssh-keygen is too old to check the release's signature.
  Signatures are checked with OpenSSH 8.1 or later${version:+; this system has $version}.
  Nothing was downloaded and nothing was installed. This says nothing about
  the release itself: it has not been looked at.

  To go on, do one of these:
    - Upgrade OpenSSH to 8.1 or later, and run this again.
    - Check a download by hand. The steps are in "Checking a download", and
      in "When ssh-keygen is too old", of
      $REPOSITORY/blob/main/docs/PACKAGING.md
      The release key's fingerprint is
      $RELEASE_KEY_FINGERPRINT
TOO_OLD
    exit 1
}

# verify_release DIR checks the signature of the checksum file in DIR, and
# stops the script when it is not the release key's.
verify_release() {
    printf '%s namespaces="%s" %s\n' "$SIGNER" "$SIGNATURE_NAMESPACE" "$RELEASE_KEY" > "$1/allowed_signers"
    if ! ssh-keygen -Y verify -f "$1/allowed_signers" -I "$SIGNER" -n "$SIGNATURE_NAMESPACE" \
        -s "$1/$SIGNATURE" < "$1/$CHECKSUMS" > "$1/verify.log" 2>&1; then
        sed 's/^/  /' "$1/verify.log" >&2
        die "REFUSED: the checksum file is not signed by the RaadMap release key. Nothing was installed."
    fi
}

# archive_name DIR SYSTEM MACHINE prints the name of the archive for this
# system, as the signed checksum file lists it. When a version was asked
# for, it is the archive of that version and no other: the name a release
# gives it carries its version, and the signature covers the name. A
# mirror cannot hand over another signed release in its place.
archive_name() {
    ending="_$2_$3.tar.gz"
    if [ -n "$WANTED_VERSION" ]; then
        wanted=${PROGRAM}_$WANTED_VERSION$ending
        if ! awk -v name="$wanted" '$2 == name { found = 1 } END { exit !found }' "$1/$CHECKSUMS"; then
            die "REFUSED: the release at $BASE is not version $WANTED_VERSION; its signed checksum file lists no $wanted. Nothing was installed."
        fi
        say "$wanted"
        return
    fi
    names=$(awk -v ending="$ending" 'length($2) > length(ending) && substr($2, length($2) - length(ending) + 1) == ending { print $2 }' "$1/$CHECKSUMS")
    case "$names" in
        "") die "the release has no archive for $2 on $3" ;;
        *[!A-Za-z0-9._+-]*)
            [ "$(printf '%s\n' "$names" | wc -l)" -eq 1 ] ||
                die "the release lists more than one archive for $2 on $3; name the one to install with --version"
            die "the release lists an archive name that is not a plain file name" ;;
    esac
    say "$names"
}

# version_of NAME SYSTEM MACHINE prints the version an archive's name
# carries.
version_of() {
    named=${1#"${PROGRAM}_"}
    say "${named%"_$2_$3.tar.gz"}"
}

# verify_archive DIR NAME checks the archive against the signed checksums.
verify_archive() {
    expected=$(awk -v name="$2" '$2 == name { print $1 }' "$1/$CHECKSUMS")
    actual=$(sha256_of "$1/$2")
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        die "REFUSED: $2 does not match its signed checksum (expected $expected, got $actual). Nothing was installed."
    fi
}

install_release() {
    system=$(system_name)
    machine=$(machine_name)
    have tar || die "tar is needed to unpack the release"
    need_signature_check
    # A program of that name that is not RaadMap's, such as a package
    # manager's link into its own folder, is never written over.
    is_free "$BIN_DIR/$PROGRAM" ||
        die "$BIN_DIR/$PROGRAM already exists and is not RaadMap as this script installs it (a package manager's link, for example). Nothing was downloaded and nothing was installed. Remove it the way it was installed, or choose another folder with --prefix."

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT INT TERM

    # A release folder on this machine (file://) is copied from, not downloaded.
    case "$BASE" in
        file://*) verb=Copying ;;
        *) verb=Downloading ;;
    esac
    say "$verb the checksums and their signature from $BASE"
    fetch "$BASE/$CHECKSUMS" "$work/$CHECKSUMS"
    fetch "$BASE/$SIGNATURE" "$work/$SIGNATURE"
    verify_release "$work"
    say "The checksum file is signed by the RaadMap release key."

    archive=$(archive_name "$work" "$system" "$machine")
    release_version=$(version_of "$archive" "$system" "$machine")
    say "The release is RaadMap $release_version."
    say "$verb $archive"
    fetch "$BASE/$archive" "$work/$archive"
    verify_archive "$work" "$archive"
    say "The archive matches its signed checksum."

    mkdir "$work/unpacked"
    tar -xzf "$work/$archive" -C "$work/unpacked"
    from=$work/unpacked
    [ -f "$from/$PROGRAM" ] || die "the archive holds no $PROGRAM"

    choose_sudo
    say "Installing RaadMap $release_version under $PREFIX:"
    $SUDO install -d "$BIN_DIR" "$MAN_DIR" "$BASH_DIR" "$ZSH_DIR"
    put 755 "$from/$PROGRAM" "$BIN_DIR/$PROGRAM"
    put_ours 644 "$from/man/$PROGRAM.1" "$MAN_DIR/$PROGRAM.1"
    put_ours 644 "$from/completions/$PROGRAM.bash" "$BASH_DIR/$PROGRAM"
    put_ours 644 "$from/completions/_$PROGRAM" "$ZSH_DIR/_$PROGRAM"
    install_fish "$from/completions" "$PROGRAM"

    # The short name is installed whole or not at all: the program's link,
    # the manual's and the completions'. A manual or a completion for a
    # name that runs another program would describe the wrong one.
    other=$(other_short_name)
    if [ -z "$other" ]; then
        link_short_name "$BIN_DIR" "$PROGRAM" "$SHORT_NAME"
        link_short_name "$MAN_DIR" "$PROGRAM.1" "$SHORT_NAME.1"
        link_short_name "$BASH_DIR" "$PROGRAM" "$SHORT_NAME"
        install_fish "$from/completions" "$SHORT_NAME"
        names="\"$PROGRAM\" or \"$SHORT_NAME\""
    else
        remove_short_names
        say ""
        say "Another program called \"$SHORT_NAME\" is on this system: $other"
        say "It was left alone. The short name was not installed: no \"$SHORT_NAME\" program,"
        say "no manual page under that name and no completion for it. RaadMap runs as \"$PROGRAM\"."
        names="\"$PROGRAM\""
    fi

    say ""
    say "Installed: $("$BIN_DIR/$PROGRAM" --version)"
    case ":$PATH:" in
        *":$BIN_DIR:"*) say "Type $names in any terminal to run it, and \"man $PROGRAM\" for the manual." ;;
        *) say "$BIN_DIR is not on your PATH. Add this line to your shell's start-up file, then open a new terminal:"
           say "  export PATH=\"$BIN_DIR:\$PATH\"" ;;
    esac
    say ""
    say "To remove RaadMap again, run this script with --uninstall${PREFIX_WORDS}, or delete the files listed above."
    say "The vulnerability index and the registry copy, if you built them, are in your cache directory (see \"$PROGRAM vuln status\")."
}

# remove_file FILE removes one file or link, when it is there.
remove_file() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        $SUDO rm -f "$1"
        say "  removed $1"
    fi
}

# remove_ours FILE removes FILE when it is RaadMap's, and leaves and names
# anything else of that name.
remove_ours() {
    if is_ours "$1"; then
        remove_file "$1"
    elif ! is_free "$1"; then
        say "  left alone: $1 is not RaadMap's"
    fi
}

# remove_short_name DIR TARGET NAME removes DIR/NAME only when it is the
# link this script made.
remove_short_name() {
    if is_our_link "$1/$3" "$2"; then
        remove_file "$1/$3"
    fi
}

# remove_short_names removes everything this script installs for the short
# name under the prefix, and nothing that is not RaadMap's.
remove_short_names() {
    remove_short_name "$BIN_DIR" "$PROGRAM" "$SHORT_NAME"
    remove_short_name "$MAN_DIR" "$PROGRAM.1" "$SHORT_NAME.1"
    remove_short_name "$BASH_DIR" "$PROGRAM" "$SHORT_NAME"
    remove_fish "$SHORT_NAME"
}

uninstall_release() {
    choose_sudo
    say "Removing RaadMap from $PREFIX:"
    remove_short_names
    remove_ours "$BIN_DIR/$PROGRAM"
    remove_ours "$MAN_DIR/$PROGRAM.1"
    remove_ours "$BASH_DIR/$PROGRAM"
    remove_ours "$ZSH_DIR/_$PROGRAM"
    remove_fish "$PROGRAM"
    say "Done. Folders are left in place."
}

main() {
    PREFIX=/usr/local
    PREFIX_WORDS=
    # WHERE says how the prefix was chosen: "system" for the default,
    # "user" for --user and "named" for --prefix.
    WHERE=system
    # WANTED_VERSION is the release asked for with --version, or nothing
    # for the latest.
    WANTED_VERSION=
    from=
    action=install
    while [ $# -gt 0 ]; do
        case "$1" in
            --user)
                PREFIX=$HOME/.local
                PREFIX_WORDS=" --user"
                WHERE=user ;;
            --prefix)
                [ $# -ge 2 ] || die "--prefix needs a folder"
                PREFIX=$2
                PREFIX_WORDS=" --prefix $2"
                WHERE=named
                shift ;;
            --version)
                [ $# -ge 2 ] || die "--version needs a version, such as 0.1.0"
                WANTED_VERSION=${2#v}
                case "$WANTED_VERSION" in
                    "" | *[!A-Za-z0-9._+-]*) die "--version takes a version written like 0.1.0, not $2" ;;
                esac
                shift ;;
            --from)
                [ $# -ge 2 ] || die "--from needs an address"
                from=${2%/}
                shift ;;
            --uninstall) action=uninstall ;;
            -h | --help)
                usage
                exit 0 ;;
            *) die "unknown option $1; run with --help for the options" ;;
        esac
        shift
    done
    case "$PREFIX" in
        /*) ;;
        *) die "the prefix must be a full path, beginning with /" ;;
    esac
    set_folders

    if [ "$action" = uninstall ]; then
        uninstall_release
        return
    fi

    if [ -n "$from" ]; then
        BASE=$from
    elif [ -n "$WANTED_VERSION" ]; then
        BASE=$REPOSITORY/releases/download/v$WANTED_VERSION
    else
        BASE=$REPOSITORY/releases/latest/download
    fi
    install_release
}

# The script does nothing until this last line has arrived, so a download
# that was cut short runs nothing at all.
main "$@"
