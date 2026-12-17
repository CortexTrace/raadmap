package maker

import (
	"context"
	"errors"
	"fmt"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/sudo"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// updateHelp describes the update command.
const updateHelp = `Downloads the IEEE Registration Authority's public lists of hardware
address blocks (MA-L, MA-M, MA-S and the older IAB) and replaces the local
copy in one step. The copy in place stays in use until the new one is
complete, so a failed or interrupted update changes nothing.

The lists come from the IEEE's own server over HTTPS, one request each.
The request says nothing about your network or anything you have scanned.
A copy less than a day old is kept as it is unless -force is given.

An update needs no special privileges: run it as yourself. Under sudo it
is refused, since it would leave files owned by root in your folders.`

// update runs "vendor update".
func (c command) update(ctx context.Context, args []string) int {
	fs := c.newFlags(commandUpdate, "[flags]", updateHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	force := fs.Bool("force", false, "download even if the copy in place is less than a day old")
	quiet := fs.Bool("q", false, "print no progress")
	if status, stop := c.parse(fs, args); stop {
		return status
	}
	if fs.NArg() > 0 {
		c.errorLine("raadmap vendor update: unexpected argument %s", output.EchoQuoted(fs.Arg(0)))
		return ExitUsage
	}
	if c.underSudo() {
		return c.fail(sudo.Refusal("raadmap vendor update"))
	}
	copyDir, err := c.copyDir(*dir)
	if err != nil {
		return c.fail(err)
	}
	if fresh := Fresh(copyDir, c.now()); fresh != nil && !*force {
		terminal.WriteLinef(c.stdout, "The copy in %s is up to date: downloaded %s. The next update is due after %s; use -force to download now.",
			copyDir, stamp(fresh.Fetched), stamp(fresh.Next))
		return ExitOK
	}
	opts := Options{Dir: copyDir, Force: true, Registries: c.registries, Now: c.now, sleep: c.sleep}
	if !*quiet {
		terminal.WriteLinef(c.stderr, "Downloading the IEEE hardware address registries into %s", copyDir)
		opts.Progress = c.progress
	}
	table, err := Update(ctx, opts)
	switch {
	case err != nil && ctx.Err() != nil:
		c.errorLine("raadmap vendor: the update was interrupted. Any copy already in place is unchanged.")
		return ExitFailed
	case err != nil:
		c.errorLine("raadmap vendor: %v", err)
		terminal.WriteLines(c.stderr, "Any copy already in place is unchanged.")
		return ExitFailed
	}
	terminal.WriteLinef(c.stdout, "Registry updated in %s: %s from %s.", copyDir, plural(table.Blocks(), "block"), plural(len(table.Sources()), "list"))
	return ExitOK
}

// progress prints one line for each list downloaded.
func (c command) progress(event Event) {
	note := ""
	if event.Skipped > 0 {
		note = fmt.Sprintf(" (%s could not be read and were left out)", plural(event.Skipped, "row"))
	}
	terminal.WriteLinef(c.stderr, "  %-5s %s%s", event.Registry, plural(event.Blocks, "block"), note)
}

// statusHelp describes the status command.
const statusHelp = `Shows where the local copy of the IEEE registries is, when it was
downloaded and how many blocks it holds from each list. It reads the copy
and uses no network. The exit status is 1 when there is no copy.`

// status runs "vendor status".
func (c command) status(args []string) int {
	fs := c.newFlags(commandStatus, "[flags]", statusHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	if status, stop := c.parse(fs, args); stop {
		return status
	}
	if fs.NArg() > 0 {
		c.errorLine("raadmap vendor status: unexpected argument %s", output.EchoQuoted(fs.Arg(0)))
		return ExitUsage
	}
	copyDir, err := c.copyDir(*dir)
	if err != nil {
		return c.fail(err)
	}
	table, err := Load(copyDir)
	if errors.Is(err, ErrNoCopy) {
		terminal.WriteLinef(c.stdout, "No copy of the IEEE registries in %s.", output.Echo(copyDir))
		terminal.WriteLines(c.stdout, `Download one with "raadmap vendor update".`)
		return ExitFailed
	}
	if err != nil {
		return c.fail(err)
	}
	c.labelled("Directory:", "   "+copyDir)
	c.labelled("Downloaded:", "  "+stamp(table.Fetched()))
	c.labelled("Blocks:", fmt.Sprintf("      %d", table.Blocks()))
	for _, source := range table.Sources() {
		terminal.WriteLinef(c.stdout, "  %-5s %6d  %s", source.Registry, source.Blocks, source.URL)
	}
	if table.Stale(c.now()) {
		terminal.WriteLinef(c.stdout, "The copy is more than %d days old; newer equipment may go unnamed. Refresh it with \"raadmap vendor update\".",
			int(StaleAfter.Hours())/hoursPerDay)
	}
	return ExitOK
}

// hoursPerDay converts an age in hours to days.
const hoursPerDay = 24

// lookupHelp describes the lookup command.
const lookupHelp = `Names the maker of each hardware address given, from the local copy. An
address may be written with colons, hyphens or dots, or with no separator.

Each line of the answer holds the address, its kind and the organisation
the IEEE lists for its block. A locally administered address was set by
software or randomised for privacy: it names no maker and is never given
one. The command reads the local copy and uses no network.`

// Words for the kind column of "vendor lookup".
const (
	// wordGroup marks a multicast or broadcast address.
	wordGroup = "group"
	// wordNotListed stands in for a vendor the registry does not list.
	wordNotListed = "(not in the registry)"
	// wordNoMaker stands in for a vendor an address cannot have.
	wordNoMaker = "(names no maker)"
)

// lookup runs "vendor lookup".
func (c command) lookup(args []string) int {
	fs := c.newFlags(commandLookup, "[flags] ADDRESS [ADDRESS ...]", lookupHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	if status, stop := c.parse(fs, args); stop {
		return status
	}
	if fs.NArg() == 0 {
		c.errorLine("raadmap vendor lookup: give at least one hardware address")
		return ExitUsage
	}
	for _, text := range fs.Args() {
		if _, ok := Normalise(text); !ok {
			c.errorLine("raadmap vendor lookup: %s is not a hardware address", output.EchoQuoted(text))
			return ExitUsage
		}
	}
	copyDir, err := c.copyDir(*dir)
	if err != nil {
		return c.fail(err)
	}
	table, err := Load(copyDir)
	if err != nil && !errors.Is(err, ErrNoCopy) {
		return c.fail(err)
	}
	for _, text := range fs.Args() {
		normal, _ := Normalise(text)
		name, kind := table.Lookup(normal)
		terminal.WriteLinef(c.stdout, "%s  %-9s  %s", normal, kindWord(kind), vendorWord(name, kind, table))
	}
	if table == nil {
		terminal.WriteLinef(c.stderr, "No copy of the IEEE registries in %s, so no maker can be named. Download one with \"raadmap vendor update\".", output.Echo(copyDir))
		return ExitFailed
	}
	return ExitOK
}

// kindWord is the word printed for an address's kind.
func kindWord(kind string) string {
	if kind == "" {
		return wordGroup
	}
	return kind
}

// vendorWord is what is printed in the vendor column: the organisation,
// or why there is none.
func vendorWord(name, kind string, table *Table) string {
	switch {
	case name != "":
		return name
	case kind != output.AddressUniversal:
		return wordNoMaker
	case table == nil:
		return MissingNote
	default:
		return wordNotListed
	}
}
