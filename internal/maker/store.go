package maker

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The local copy is one text file, so that it is replaced whole with a
// single rename and a person can read it. It opens with header lines that
// start with '#', then holds one line for each block: the block's prefix
// in hexadecimal, a tab, and the organisation.
//
//	# RaadMap copy of the IEEE hardware address registries, format 1
//	# fetched	2026-12-15T11:50:00Z
//	# source	MA-L	https://standards-oui.ieee.org/oui/oui.csv	38512
//	3c22fb	Example Maker Ltd
//
// The number of digits in a prefix says how long it is: six for a large
// block, seven for a medium one and nine for a small one.
const (
	// CopyFile is the name of the local copy inside its directory.
	CopyFile = "registry.tsv"
	// formatLine is the first line of a copy this version can read.
	formatLine = "# RaadMap copy of the IEEE hardware address registries, format 1"
	// headerMark starts a header line.
	headerMark = "#"
	// fetchedKey and sourceKey name the header lines that carry facts.
	fetchedKey = "fetched"
	sourceKey  = "source"
	// fieldSeparator separates the fields of a line.
	fieldSeparator = "\t"
	// sourceFields is how many fields a source line has after its key:
	// registry, address, blocks.
	sourceFields = 3
	// blockFields is how many fields a block's line has.
	blockFields = 2
)

// Bounds on reading the copy. The file is the user's own, but a damaged
// or replaced file must not be able to fill memory.
const (
	// maxLineBytes bounds one line.
	maxLineBytes = 4096
	// maxCopyBlocks bounds the blocks read.
	maxCopyBlocks = 4 * maxBlocks
	// maxSources bounds the source lines read.
	maxSources = 16
)

// Permissions for what an update writes. The copy is public data, so it
// needs no more protection than any other file of the user's.
const (
	dirPerm  = 0o755
	filePerm = 0o644
)

// ErrNoCopy reports that the registry has not been downloaded into the
// directory looked at.
var ErrNoCopy = errors.New("the IEEE registry has not been downloaded")

// errDamaged marks a local copy that cannot be read as one.
var errDamaged = errors.New("the local copy of the IEEE registry is damaged")

// Load reads the local copy in dir. It returns ErrNoCopy when there is
// none, and an error that says the copy is damaged when it cannot be read.
func Load(dir string) (*Table, error) {
	file, err := os.Open(filepath.Join(dir, CopyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCopy
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	table, err := readCopy(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, CopyFile), err)
	}
	return table, nil
}

// readCopy parses a local copy.
func readCopy(r io.Reader) (*Table, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, maxLineBytes), maxLineBytes)
	if !lines.Scan() || lines.Text() != formatLine {
		return nil, fmt.Errorf("%w: it does not open with the expected first line", errDamaged)
	}
	table := newTable()
	for lines.Scan() {
		line := lines.Text()
		var err error
		if strings.HasPrefix(line, headerMark) {
			err = table.readHeader(line)
		} else {
			err = table.readBlock(line)
		}
		if err != nil {
			return nil, err
		}
		if table.Blocks() > maxCopyBlocks {
			return nil, fmt.Errorf("%w: it holds more than %d blocks", errDamaged, maxCopyBlocks)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", errDamaged, err)
	}
	if table.fetched.IsZero() {
		return nil, fmt.Errorf("%w: it does not say when it was downloaded", errDamaged)
	}
	return table, nil
}

// readHeader reads one header line. A header this version does not know
// is skipped, so a later version may add to them.
func (t *Table) readHeader(line string) error {
	fields := strings.Split(strings.TrimSpace(strings.TrimPrefix(line, headerMark)), fieldSeparator)
	switch fields[0] {
	case fetchedKey:
		if len(fields) < 2 {
			return fmt.Errorf("%w: the download date is missing", errDamaged)
		}
		fetched, err := time.Parse(time.RFC3339, fields[1])
		if err != nil {
			return fmt.Errorf("%w: the download date cannot be read", errDamaged)
		}
		t.fetched = fetched
	case sourceKey:
		if len(fields) != sourceFields+1 || len(t.sources) >= maxSources {
			return fmt.Errorf("%w: a source line cannot be read", errDamaged)
		}
		blocks, err := strconv.Atoi(fields[3])
		if err != nil || blocks < 0 {
			return fmt.Errorf("%w: a source line cannot be read", errDamaged)
		}
		t.sources = append(t.sources, Source{Registry: cleanName(fields[1]), URL: cleanName(fields[2]), Blocks: blocks})
	}
	return nil
}

// readBlock reads one block's line. The name is cleaned again on the way
// in: the file may have been edited since the update wrote it.
func (t *Table) readBlock(line string) error {
	fields := strings.SplitN(line, fieldSeparator, blockFields)
	if len(fields) != blockFields {
		return fmt.Errorf("%w: a line is not a prefix and a name", errDamaged)
	}
	bits := len(fields[0]) * bitsPerDigit
	if !slices.Contains(prefixLengths, bits) {
		return fmt.Errorf("%w: a prefix has an unexpected length", errDamaged)
	}
	prefix, err := strconv.ParseUint(fields[0], 16, 64)
	organisation := cleanName(fields[1])
	if err != nil || organisation == "" {
		return fmt.Errorf("%w: a line is not a prefix and a name", errDamaged)
	}
	t.put(bits, prefix, organisation)
	return nil
}

// writeCopy writes the table as a local copy, in a fixed order so that two
// copies of the same listings are the same bytes.
func (t *Table) writeCopy(w io.Writer) error {
	out := bufio.NewWriter(w)
	fmt.Fprintln(out, formatLine)
	fmt.Fprintf(out, "%s %s%s%s\n", headerMark, fetchedKey, fieldSeparator, t.fetched.UTC().Format(time.RFC3339))
	for _, source := range t.sources {
		fmt.Fprintf(out, "%s %s%s%s%s%s%s%d\n", headerMark, sourceKey, fieldSeparator,
			source.Registry, fieldSeparator, source.URL, fieldSeparator, source.Blocks)
	}
	lengths := slices.Sorted(slices.Values(prefixLengths))
	for _, bits := range lengths {
		digits := bits / bitsPerDigit
		for _, prefix := range slices.Sorted(maps.Keys(t.blocks[bits])) {
			fmt.Fprintf(out, "%0*x%s%s\n", digits, prefix, fieldSeparator, t.blocks[bits][prefix])
		}
	}
	return out.Flush()
}

// save replaces the local copy in dir with the table, in one step: the new
// copy is written beside the old one and renamed over it, so a lookup
// running at that moment reads one whole copy or the other.
func (t *Table) save(dir string) error {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	pending, err := os.CreateTemp(dir, CopyFile+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(pending.Name())
	if err := t.writeCopy(pending); err != nil {
		pending.Close()
		return err
	}
	if err := pending.Chmod(filePerm); err != nil {
		pending.Close()
		return err
	}
	if err := pending.Close(); err != nil {
		return err
	}
	return os.Rename(pending.Name(), filepath.Join(dir, CopyFile))
}
