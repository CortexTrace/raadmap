package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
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
	// kept is set for the file a continued scan was read from: what it
	// holds is left in place until this run has something to write there,
	// and is emptied only then. A run that is refused or fails before that
	// leaves the earlier scan as it was.
	kept bool
	// follows is set for a file that already held something when this run
	// began to add to it (--append-output).
	follows bool
}

// sinks are every place results are written.
type sinks struct {
	all []*sink
	// text chooses how the readable report is written.
	text output.TextOptions
	// screenPaint colours the readable report on standard output. A
	// report written to a file is never coloured.
	screenPaint colour.Palette
	// streamErr is the first error met while streaming.
	streamErr error
}

// sinkOptions say how the outputs of a run are opened.
type sinkOptions struct {
	// stream makes each JSON lines output receive its records port by port
	// while the scan runs; without it every output is written when the
	// scan ends, from the finished report.
	stream bool
	// text chooses how the readable report is written.
	text output.TextOptions
	// screenPaint colours the readable report on standard output.
	screenPaint colour.Palette
	// appendTo adds to each file instead of replacing it (--append-output).
	appendTo bool
	// run is what the first line of a streamed JSON lines output says.
	run output.RunInfo
	// resumed is the file a continued scan was read from, or nil.
	resumed os.FileInfo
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

// openSinks opens every output file before the scan starts, so a path
// that cannot be written stops the scan at once rather than after it.
func openSinks(outputs []cli.Output, stdout io.Writer, opts sinkOptions) (*sinks, error) {
	s := &sinks{text: opts.text, screenPaint: opts.screenPaint}
	for _, o := range outputs {
		sk := &sink{out: o, w: stdout}
		streamed := opts.stream && o.Format == output.FormatJSONLines
		if o.Path != cli.StdoutPath {
			if err := sk.open(opts); err != nil {
				s.close()
				return nil, fmt.Errorf("cannot write the %s output: %w", o.Format, err)
			}
		}
		if streamed {
			sk.lines = output.NewRunWriter(sk.w, opts.run)
		}
		s.all = append(s.all, sk)
	}
	return s, nil
}

// filePermissions are those of a results file RaadMap creates, before the
// system's own mask is applied. Results list the weaknesses of a network,
// so a new file is readable by its owner alone; a file that already exists
// keeps its mode.
const filePermissions = 0o600

// open opens the sink's file: emptied, as a rule; added to, with
// --append-output; or left as it is until the run first writes to it, when
// it is the file a continued scan was read from.
func (sk *sink) open(opts sinkOptions) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	held, statErr := os.Stat(sk.out.Path)
	exists := statErr == nil
	switch {
	case opts.appendTo:
		if err := sk.mayAppend(held, exists); err != nil {
			return err
		}
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	case exists && opts.resumed != nil && os.SameFile(held, opts.resumed):
		flags, sk.kept = os.O_WRONLY, true
	}
	shared := inSharedFolder(sk.out.Path)
	if shared {
		flags |= noFollow
	}
	f, err := os.OpenFile(sk.out.Path, flags, filePermissions)
	if err != nil {
		if link, lerr := os.Lstat(sk.out.Path); shared && lerr == nil && link.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("the file %s is a symbolic link in a folder other users may write, and a link in a shared folder is not followed: "+
				"name a file in a folder of your own", output.EchoQuoted(sk.out.Path))
		}
		return output.EchoPathError(err)
	}
	sk.w, sk.file = f, f
	sk.follows = opts.appendTo && exists && held.Size() > 0
	return nil
}

// inSharedFolder reports whether the folder that holds a path may be
// written by other users (sharedFolder). Such a user could plant a link
// under the name of a results file, so a file there is opened without
// following one. A folder that cannot be read is not called shared: the
// open then fails on its own.
func inSharedFolder(path string) bool {
	info, err := os.Stat(filepath.Dir(path))
	return err == nil && sharedFolder(info)
}

// mayAppend refuses to add to a file that cannot take more. An XML file
// holds one document: a second document after the first would leave a file
// that no reader of XML accepts, so an XML file that already holds
// something is refused, and one that is new or empty is written as usual.
func (sk *sink) mayAppend(held os.FileInfo, exists bool) error {
	if sk.out.Format != output.FormatXML || !exists || held.Size() == 0 {
		return nil
	}
	return fmt.Errorf("the file %s already holds an XML document, and --append-output cannot add a second: a file of two documents is not XML any reader accepts. "+
		"Give the XML report a new file name, or leave --append-output out to replace it", output.EchoQuoted(sk.out.Path))
}

// stream writes one record to every JSON lines output. It is called under
// the collector's lock.
func (s *sinks) stream(r output.Record) {
	for _, sk := range s.all {
		if sk.lines == nil {
			continue
		}
		err := sk.empty()
		if err == nil {
			err = sk.lines.Write(r)
		}
		if err != nil && s.streamErr == nil {
			s.streamErr = fmt.Errorf("writing %s: %w", sk.name(), err)
		}
	}
}

// finish writes the finished report to every output and closes the files:
// each with one call to output.WriteReportWith, but for a JSON lines output
// that was streamed. That one already holds the report's records, and the
// writer that wrote them closes it with what the format puts after the
// records (output.Writer.Finish).
func (s *sinks) finish(report output.Report) error {
	errs := []error{s.streamErr}
	for _, sk := range s.all {
		err := sk.empty()
		switch {
		case err != nil:
		case sk.lines != nil:
			err = sk.lines.Finish(report)
		default:
			text := s.text
			text.FollowsEarlier = sk.follows
			text.Colour = sk.paint(s.screenPaint)
			buffered := bufio.NewWriter(sk.w)
			if err = output.WriteReportWith(buffered, sk.out.Format, report, text); err == nil {
				err = buffered.Flush()
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("writing %s: %w", sk.name(), err))
		}
	}
	errs = append(errs, s.close())
	return errors.Join(errs...)
}

// paint is the palette a sink's report is written with: the screen's for
// standard output, and none for a file. A file never carries colour,
// whatever the command line says: it is read later, by a program or in an
// editor, where an escape sequence is noise.
func (sk *sink) paint(screen colour.Palette) colour.Palette {
	if sk.file != nil {
		return colour.Off()
	}
	return screen
}

// empty empties the file of a sink that kept what it held until the run
// had something to write there (see sink.kept). It does so once.
func (sk *sink) empty() error {
	if !sk.kept {
		return nil
	}
	sk.kept = false
	if err := sk.file.Truncate(0); err != nil {
		return err
	}
	_, err := sk.file.Seek(0, io.SeekStart)
	return err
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
