package terminal

import (
	"flag"
	"io"
	"os"

	"github.com/cortextrace/raadmap/internal/colour"
)

// Colours decides when the "vuln" and "vendor" commands colour what they
// print, by the same rules as the scan: the colour option, NO_COLOR and
// TERM, and whether each stream is a terminal (colour.Choose). A command
// shares one Colours between the copies of its surroundings, so that the
// option read by any of its flag sets counts for all of them.
type Colours struct {
	// Mode is what the command line says. It starts as colour.ModeOf
	// reads the whole command line, and the flag set of the command sets
	// it again when it reads its flags (AddFlags).
	Mode colour.Mode
	// Lookup reads a variable of the environment, as os.LookupEnv does;
	// nil means the process's own.
	Lookup func(string) (string, bool)
	// Describe says whether a stream is a terminal; nil means the
	// system's answer (colour.StreamOf).
	Describe func(io.Writer) colour.Stream
}

// NewColours returns the colours of a command whose words after the
// command's name are args.
func NewColours(args []string) *Colours {
	return &Colours{Mode: colour.ModeOf(args)}
}

// PaletteFor returns the palette for what is written to w.
func (c *Colours) PaletteFor(w io.Writer) colour.Palette {
	if c == nil {
		return colour.Off()
	}
	lookup, describe := c.Lookup, c.Describe
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if describe == nil {
		describe = colour.StreamOf
	}
	return colour.Choose(c.Mode, lookup, describe(w))
}

// colourFlagHelp describes the colour option in a command's list of flags.
const colourFlagHelp = "when to colour what is printed: auto, always or never (also spelt -colour)"

// AddFlags declares the colour option on a command's flag set, under both
// its spellings, so that the command takes it as the scan does.
func (c *Colours) AddFlags(fs *flag.FlagSet) {
	for _, name := range colour.OptionNames {
		fs.Var(&c.Mode, name, colourFlagHelp)
	}
}
