package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/output"
)

// sink is one place results are written: a file or standard output, in one
// format.
type sink struct {
	out cli.Output
	w   io.Writer
	// file is the file to close when the sink is one; nil for standard
	// output.
	file *os.File
	// lines is set for JSON lines that are written port by port while the
	// scan runs, so a long scan shows its results as it finds them.
	lines *output.Writer
}

// sinks are every place results are written.
type sinks struct {
	all []*sink
	// text chooses how the readable report is written.
	text output.TextOptions
	// streamErr is the first error met while streaming.
	streamErr error
}

// formatsReady reports an error for the first format this build cannot
// write. It asks the writer itself, with an empty report, so the answer
// cannot drift from what output.WriteReport does, and it is asked before
// the scan so nobody waits for a scan whose results cannot be written.
func formatsReady(outputs []cli.Output) error {
	for _, o := range outputs {
		if err := output.WriteReport(io.Discard, o.Format, output.Report{}); err != nil {
			return fmt.Errorf("the %s output cannot be written by this build of RaadMap (%w); JSON lines (-oJ) can", o.Format, err)
		}
	}
	return nil
}

// openSinks creates every output file before the scan starts, so a path
// that cannot be written stops the scan at once rather than after it.
// stream makes each JSON lines output receive its records port by port
// while the scan runs; without it every output is written when the scan
// ends, from the finished report. text chooses how the readable report is
// written.
func openSinks(outputs []cli.Output, stdout io.Writer, stream bool, text output.TextOptions) (*sinks, error) {
	s := &sinks{text: text}
	for _, o := range outputs {
		sk := &sink{out: o, w: stdout}
		if o.Path != cli.StdoutPath {
			f, err := os.Create(o.Path)
			if err != nil {
				s.close()
				return nil, fmt.Errorf("cannot write the %s output: %w", o.Format, output.EchoPathError(err))
			}
			sk.w, sk.file = f, f
		}
		if stream && o.Format == output.FormatJSONLines {
			sk.lines = output.NewWriter(sk.w)
		}
		s.all = append(s.all, sk)
	}
	return s, nil
}

// stream writes one record to every JSON lines output. It is called under
// the collector's lock.
func (s *sinks) stream(r output.Record) {
	for _, sk := range s.all {
		if sk.lines == nil {
			continue
		}
		if err := sk.lines.Write(r); err != nil && s.streamErr == nil {
			s.streamErr = fmt.Errorf("writing %s: %w", sk.name(), err)
		}
	}
}

// finish writes the finished report to every output, each with one call to
// output.WriteReportWith, and closes the files. A JSON lines output that was
// streamed already holds the report's records, so it is given the report
// without them and receives only what the format puts after the records.
func (s *sinks) finish(report output.Report) error {
	errs := []error{s.streamErr}
	for _, sk := range s.all {
		rest := report
		if sk.lines != nil {
			rest.Records = nil
		}
		buffered := bufio.NewWriter(sk.w)
		err := output.WriteReportWith(buffered, sk.out.Format, rest, s.text)
		if err == nil {
			err = buffered.Flush()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("writing %s: %w", sk.name(), err))
		}
	}
	errs = append(errs, s.close())
	return errors.Join(errs...)
}

// close closes every file still open. It is safe to call twice.
func (s *sinks) close() error {
	var errs []error
	for _, sk := range s.all {
		if sk.file == nil {
			continue
		}
		if err := sk.file.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing %s: %w", sk.name(), err))
		}
		sk.file = nil
	}
	return errors.Join(errs...)
}

// name says where a sink writes, for a message.
func (sk *sink) name() string {
	if sk.out.Path == cli.StdoutPath {
		return "standard output"
	}
	return sk.out.Path
}
