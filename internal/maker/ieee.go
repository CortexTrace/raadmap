package maker

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Registry describes one public listing of the IEEE Registration
// Authority.
type Registry struct {
	// Name is the IEEE's name for the registry. Each row of its listing
	// starts with it.
	Name string
	// URL is the IEEE's own address for the listing as a CSV file.
	URL string
	// PrefixBits is how many leading bits of an address name the holder
	// of one of the registry's blocks.
	PrefixBits int
}

// Registries are the listings an update downloads: the three registries
// the IEEE assigns hardware address blocks from today, and the Individual
// Address Blocks it assigned until MA-S replaced them in 2014, which
// equipment still in use carries. The addresses are the ones the IEEE
// Registration Authority's own page links to, written with HTTPS (see
// docs/VENDORS.md, "Why the lists are not built in").
func Registries() []Registry {
	return []Registry{
		{Name: "MA-L", URL: "https://standards-oui.ieee.org/oui/oui.csv", PrefixBits: largePrefixBits},
		{Name: "MA-M", URL: "https://standards-oui.ieee.org/oui28/mam.csv", PrefixBits: mediumPrefixBits},
		{Name: "MA-S", URL: "https://standards-oui.ieee.org/oui36/oui36.csv", PrefixBits: smallPrefixBits},
		{Name: "IAB", URL: "https://standards-oui.ieee.org/iab/iab.csv", PrefixBits: smallPrefixBits},
	}
}

// The layout of a listing: a header row, then one row for each block.
const (
	// columnRegistry, columnAssignment and columnOrganisation are the
	// columns a listing's rows are read from. A fourth column, the
	// organisation's postal address, is not kept.
	columnRegistry     = 0
	columnAssignment   = 1
	columnOrganisation = 2
	// minColumns is the fewest columns a row must have.
	minColumns = 3
	// bitsPerDigit is how many bits one hexadecimal digit of an
	// assignment stands for.
	bitsPerDigit = 4
	// byteOrderMark may open a UTF-8 file; it is not part of the header.
	byteOrderMark = "\ufeff"
)

// headerColumns are the names the first three columns of a listing carry.
// A listing that opens differently is refused: the layout has changed, or
// the answer is not a listing at all.
var headerColumns = []string{"Registry", "Assignment", "Organization Name"}

// Bounds on what one listing may hold, so a wrong or hostile answer cannot
// fill memory. The largest listing held 40,696 blocks on 2026-12-15.
const (
	// maxBlocks is the most blocks kept from one listing.
	maxBlocks = 1 << 20
	// maxSkippedRows is how many rows may be unreadable before the listing
	// is refused as damaged.
	maxSkippedRows = 1000
	// maxNameRunes bounds an organisation's name.
	maxNameRunes = 120
)

// errLayout marks an answer that is not a listing in the expected layout.
var errLayout = errors.New("the listing does not have the expected layout")

// block is one assignment read from a listing.
type block struct {
	// prefix is the block's leading bits as a number.
	prefix uint64
	// organisation is the cleaned name of the block's holder.
	organisation string
}

// parseListing reads one registry's listing. It returns the blocks and
// how many rows it could not read. Organisation names are untrusted text:
// each is stripped of control characters and bounded.
func parseListing(r io.Reader, registry Registry) (blocks []block, skipped int, err error) {
	rows := csv.NewReader(r)
	rows.FieldsPerRecord = -1
	rows.LazyQuotes = true
	rows.ReuseRecord = true
	header, err := rows.Read()
	if err != nil || !isHeader(header) {
		return nil, 0, errLayout
	}
	for {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var malformed *csv.ParseError
		if errors.As(err, &malformed) {
			skipped++
		} else if err != nil {
			return nil, skipped, err
		} else if b, ok := readRow(row, registry); ok {
			blocks = append(blocks, b)
		} else {
			skipped++
		}
		if skipped > maxSkippedRows {
			return nil, skipped, fmt.Errorf("%w: more than %d unreadable rows", errLayout, maxSkippedRows)
		}
		if len(blocks) > maxBlocks {
			return nil, skipped, fmt.Errorf("the listing holds more than %d blocks", maxBlocks)
		}
	}
	if len(blocks) == 0 {
		return nil, skipped, fmt.Errorf("%w: it lists no block", errLayout)
	}
	return blocks, skipped, nil
}

// isHeader reports whether row is the header of a listing.
func isHeader(row []string) bool {
	if len(row) < len(headerColumns) {
		return false
	}
	for i, want := range headerColumns {
		got := strings.TrimSpace(row[i])
		if i == 0 {
			got = strings.TrimPrefix(got, byteOrderMark)
		}
		if !strings.EqualFold(got, want) {
			return false
		}
	}
	return true
}

// readRow turns one row of a listing into a block. It refuses a row that
// belongs to another registry, whose assignment is not the right number
// of hexadecimal digits, or that names no organisation.
func readRow(row []string, registry Registry) (block, bool) {
	if len(row) < minColumns || strings.TrimSpace(row[columnRegistry]) != registry.Name {
		return block{}, false
	}
	assignment := strings.TrimSpace(row[columnAssignment])
	if len(assignment)*bitsPerDigit != registry.PrefixBits {
		return block{}, false
	}
	prefix, err := strconv.ParseUint(assignment, 16, 64)
	if err != nil {
		return block{}, false
	}
	organisation := cleanName(row[columnOrganisation])
	if organisation == "" {
		return block{}, false
	}
	return block{prefix: prefix, organisation: organisation}, true
}

// cleanName makes an organisation's name safe to store and print: no
// control character, no line break, and no longer than maxNameRunes.
func cleanName(name string) string {
	return safetext.Clean(name, maxNameRunes)
}
