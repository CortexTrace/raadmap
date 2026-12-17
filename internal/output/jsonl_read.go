package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// This file reads RaadMap's own JSON lines back, for a run that continues
// an earlier scan (--resume).

// ErrNotJSONLines is returned by ReadJSONLines for a stream that is not
// the JSON lines of a RaadMap scan. The error that wraps it says what was
// found in their place.
var ErrNotJSONLines = errors.New("not the JSON lines of a RaadMap scan")

// maxJSONLineBytes bounds one line read back. A port's line holds a few
// kilobytes; the bound is there so that a file of another kind, with no
// line break in it, is refused and not read whole into memory.
const maxJSONLineBytes = 16 << 20

// Earlier is a scan read back from its JSON lines.
type Earlier struct {
	// Run is the line that opened the scan.
	Run RunInfo
	// Records are its port lines, Hosts its host lines and Caveats its
	// caveat lines, each in the order the file holds them.
	Records []Record
	Hosts   []Host
	Caveats []Caveat
}

// kindOnly reads the "record" key of a line, which says what the line is.
type kindOnly struct {
	Record string `json:"record"`
}

// ReadJSONLines reads the JSON lines of one scan back. Where several runs
// were added to one stream (--append-output), the last of them is
// returned: each run opens with its own first line, and what came before
// the last of those belongs to an earlier scan.
//
// The first line must be the line that opens a run, written by RaadMap in
// the layout this build writes; anything else is refused with
// ErrNotJSONLines. A last line that was cut off in the middle, as a program
// that was killed while writing leaves it, is left out; any other line that
// cannot be read is an error. A line of a kind this build does not know is
// passed over, so that a later build may add one.
func ReadJSONLines(r io.Reader) (*Earlier, error) {
	reader := bufio.NewReaderSize(r, bufio.MaxScanTokenSize)
	var earlier *Earlier
	for number := 1; ; number++ {
		line, complete, err := readLine(reader)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			if !complete {
				break
			}
			continue
		}
		next, err := earlier.take(line, number)
		switch {
		case err != nil && !complete:
			// A last line with no line break was cut off while it was
			// being written; what it would have said is not known.
		case err != nil:
			return nil, err
		default:
			earlier = next
		}
		if !complete {
			break
		}
	}
	if earlier == nil {
		return nil, fmt.Errorf("%w: it is empty", ErrNotJSONLines)
	}
	return earlier, nil
}

// readLine reads one line without its line break. complete is false for
// the text after the last line break of the stream.
func readLine(reader *bufio.Reader) (line []byte, complete bool, err error) {
	for {
		part, readErr := reader.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxJSONLineBytes {
			return nil, false, fmt.Errorf("%w: it holds a line of more than %d bytes", ErrNotJSONLines, maxJSONLineBytes)
		}
		switch {
		case readErr == nil:
			return bytes.TrimSuffix(line, []byte("\n")), true, nil
		case errors.Is(readErr, bufio.ErrBufferFull):
			continue
		case errors.Is(readErr, io.EOF):
			return line, false, nil
		default:
			return nil, false, readErr
		}
	}
}

// take reads one line into the scan it belongs to and returns that scan:
// the receiver, or a new one when the line opens a run. number is the
// line's place in the stream, for a message.
func (e *Earlier) take(line []byte, number int) (*Earlier, error) {
	var kind kindOnly
	if err := json.Unmarshal(line, &kind); err != nil {
		if e == nil {
			return nil, fmt.Errorf("%w: its first line is not JSON", ErrNotJSONLines)
		}
		return nil, fmt.Errorf("line %d is not JSON: %w", number, err)
	}
	if kind.Record == runRecordKind {
		return openRun(line)
	}
	if e == nil {
		return nil, fmt.Errorf("%w: its first line does not open a run (a file written by an earlier version of RaadMap has no such line and cannot be continued)", ErrNotJSONLines)
	}
	var err error
	switch kind.Record {
	case "":
		var record Record
		if err = json.Unmarshal(line, &record); err == nil {
			e.Records = append(e.Records, record)
		}
	case hostRecordKind:
		var host hostLine
		if err = json.Unmarshal(line, &host); err == nil {
			e.Hosts = append(e.Hosts, host.Host)
		}
	case caveatRecordKind:
		var caveat caveatLine
		if err = json.Unmarshal(line, &caveat); err == nil {
			e.Caveats = append(e.Caveats, caveat.Caveat)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("line %d cannot be read: %w", number, err)
	}
	return e, nil
}

// openRun reads the line that opens a run and returns the empty scan it
// opens.
func openRun(line []byte) (*Earlier, error) {
	var run runLine
	if err := json.Unmarshal(line, &run); err != nil {
		return nil, fmt.Errorf("%w: the line that opens a run cannot be read (%v)", ErrNotJSONLines, err)
	}
	if run.Scanner != RunScanner {
		return nil, fmt.Errorf("%w: it names %s as the program that wrote it", ErrNotJSONLines, EchoQuoted(run.Scanner))
	}
	if run.Layout != RunLayout {
		return nil, fmt.Errorf("%w in a layout this version reads: it is in layout %d, and this version reads layout %d", ErrNotJSONLines, run.Layout, RunLayout)
	}
	return &Earlier{Run: run.RunInfo}, nil
}
