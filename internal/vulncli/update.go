package vulncli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/sudo"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// updateHelp describes the update command.
const updateHelp = `Downloads the public vulnerability data for every product RaadMap can
identify and replaces the local index in one step. The index in place stays
in use until the new one is complete; an interrupted update continues where
it stopped the next time it is run.

Sources: the US National Vulnerability Database (records, scores, affected
releases), the CISA Known Exploited Vulnerabilities catalogue, and the EPSS
exploitation probability scores published by FIRST.

Requests to the NVD are paced as it asks: one every six seconds, or one
every two seconds when the NVD_API_KEY environment variable holds an API
key. The key is sent only to the NVD and is never printed or stored.

An update needs no special privileges: run it as yourself. Under sudo it
is refused, since it would leave files owned by root in your folders.`

// update runs "vuln update".
func (e env) update(ctx context.Context, args []string) int {
	fs := e.newFlags(commandUpdate, "[flags]", updateHelp)
	dir := fs.String("dir", "", dirFlagHelp)
	dbDir := fs.String("db", "", dbFlagHelp)
	force := fs.Bool("force", false, "update even if the index is less than two hours old, and start afresh instead of continuing an interrupted update")
	noKEV := fs.Bool("no-kev", false, "leave out the catalogue of known exploited vulnerabilities")
	noEPSS := fs.Bool("no-epss", false, "leave out the exploitation probability scores")
	quiet := fs.Bool("q", false, "print no progress")
	if status, stop := e.parse(fs, args); stop {
		return status
	}
	if fs.NArg() > 0 {
		e.errorLine("raadmap vuln update: unexpected argument %s", output.EchoQuoted(fs.Arg(0)))
		return ExitUsage
	}
	if e.underSudo() {
		return e.fail(sudo.Refusal("raadmap vuln update"))
	}
	indexDir, err := e.indexDir(*dir)
	if err != nil {
		return e.fail(err)
	}
	products, err := table(*dbDir)
	if err != nil {
		return e.fail(err)
	}
	opts := vuln.Options{
		Dir:         indexDir,
		Products:    products.ProductIDs(),
		APIKey:      e.getenv(vuln.APIKeyEnv),
		Force:       *force,
		WithoutKEV:  *noKEV,
		WithoutEPSS: *noEPSS,
		Endpoints:   e.endpoints,
		Now:         e.now,
	}
	if !*quiet {
		e.announce(opts)
		opts.Progress = e.progress
	}
	started := e.now()
	manifest, err := vuln.Update(ctx, opts)
	var fresh *vuln.FreshError
	switch {
	case errors.As(err, &fresh):
		terminal.WriteLinef(e.stdout, "The index in %s is up to date: built %s. The next update is due after %s; use -force to update now.",
			indexDir, stamp(fresh.Built), stamp(fresh.Next))
		return ExitOK
	case err != nil:
		if ctx.Err() != nil {
			e.errorLine("raadmap vuln: the update was interrupted.")
		} else {
			e.errorLine("raadmap vuln: %v", err)
		}
		if ctx.Err() != nil || vuln.HasPending(indexDir) {
			terminal.WriteLines(e.stderr, "Any index already in place is unchanged. Run the update again to continue from where it stopped.")
		}
		return ExitFailed
	}
	terminal.WriteLinef(e.stdout, "Index updated in %s: %s for %s, in %s.",
		indexDir, plural(manifest.Vulnerabilities, "vulnerability"), plural(len(manifest.Products), "product identifier"), e.now().Sub(started).Round(time.Second))
	if !*quiet {
		e.notices()
	}
	return ExitOK
}

// announce says what an update is about to do and how long it should take.
func (e env) announce(opts vuln.Options) {
	interval, with := vuln.IntervalWithoutKey, "no API key is set ("+vuln.APIKeyEnv+")"
	if opts.APIKey != "" {
		interval, with = vuln.IntervalWithKey, "an API key is set"
	}
	estimate := max(int((time.Duration(len(opts.Products)) * interval).Round(time.Minute).Minutes()), 1)
	terminal.WriteLinef(e.stderr, "Updating the vulnerability index in %s", opts.Dir)
	terminal.WriteLinef(e.stderr, "%s, one request every %s because %s: about %s, or a little more.",
		plural(len(opts.Products), "product identifier"), interval, with, plural(estimate, "minute"))
}

// progress prints one line per step of an update.
func (e env) progress(event vuln.Event) {
	note := ""
	if event.Resumed {
		note = " (kept from the interrupted update)"
	}
	switch event.Source {
	case vuln.SourceNVD:
		terminal.WriteLinef(e.stderr, "  [%d/%d] %s: %s%s", event.Done, event.Total, vuln.Clipped(event.Product, maxEchoLen), plural(event.Records, "record"), note)
	case vuln.SourceKEV:
		terminal.WriteLinef(e.stderr, "  known exploited: %s marked from the catalogue%s", plural(event.Records, "record"), note)
	case vuln.SourceEPSS:
		terminal.WriteLinef(e.stderr, "  exploitation likelihood: scores for %s%s", plural(event.Records, "record"), note)
	}
}

// notices prints what the sources ask a program that uses them to show.
func (e env) notices() {
	terminal.WriteLines(e.stderr, "")
	for _, notice := range vuln.Notices() {
		terminal.WriteLines(e.stderr, notice)
	}
}

// stampLayout is how a time is printed.
const stampLayout = "2006-01-02 15:04:05 UTC"

// stamp prints a time in UTC.
func stamp(t time.Time) string {
	return t.UTC().Format(stampLayout)
}

// groupSize is the number of digits between separators in a printed number.
const groupSize = 3

// thousands prints a count with a comma between each group of three
// digits, for example 12,345.
func thousands(n int) string {
	digits := fmt.Sprintf("%d", n)
	sign := ""
	if n < 0 {
		sign, digits = "-", digits[1:]
	}
	out := ""
	for len(digits) > groupSize {
		out = "," + digits[len(digits)-groupSize:] + out
		digits = digits[:len(digits)-groupSize]
	}
	return sign + digits + out
}
