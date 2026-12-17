package cli

import (
	"path/filepath"
	"slices"

	"github.com/cortextrace/raadmap/internal/output"
)

// planOutputs settles where results go and how the readable report is
// written. Standard output can carry one format, and a file one format.
//
// With no output option the readable report goes to standard output. When
// results go to files the report is still shown on standard output for the
// person watching, unless -q asks for silence or another output was sent
// there with "-".
func (p *Plan) planOutputs(o *Options) error {
	p.Text = textOptions(o)
	p.Outputs = slices.Clone(o.Outputs)
	if err := checkOutputs(p.Outputs); err != nil {
		return err
	}
	p.planStylesheet(o)
	p.AppendOutput = o.AppendOutput
	if o.AppendOutput && !writesFile(p.Outputs) {
		p.Notef(appendIdleNote)
	}
	if !usesStdout(p.Outputs) && (len(p.Outputs) == 0 || !o.Quiet) {
		p.Outputs = append([]Output{{Format: output.FormatText, Path: StdoutPath}}, p.Outputs...)
	}
	return nil
}

// planStylesheet settles which stylesheet the XML report names, and tells
// the operator when one was named and no XML report is written.
func (p *Plan) planStylesheet(o *Options) {
	given := ""
	switch {
	case o.Stylesheet.Set:
		p.Stylesheet, given = o.Stylesheet.Value, "--stylesheet"
	case o.WebStylesheet:
		p.Stylesheet, given = WebStylesheet, "--webxml"
	case o.NoStylesheet:
		given = "--no-stylesheet"
	}
	writesXML := slices.ContainsFunc(p.Outputs, func(out Output) bool { return out.Format == output.FormatXML })
	if given != "" && !writesXML {
		p.Notef(stylesheetIdleNote, given)
	}
}

// writesFile reports whether an output goes to a file.
func writesFile(outputs []Output) bool {
	return slices.ContainsFunc(outputs, func(out Output) bool { return out.Path != StdoutPath })
}

// textOptions maps the command line onto the readable report: the reason
// option adds its column, and any verbosity prints the full detail. The
// number of silent addresses listed one by one stays at the report's own
// default, output.DefaultMaxSilentHosts, whatever the level of detail, so a
// verbose scan of a wide range is not buried under addresses with nothing
// to say.
func textOptions(o *Options) output.TextOptions {
	text := output.TextOptions{
		Reasons:        o.Reason || o.Everything,
		MaxSilentHosts: output.DefaultMaxSilentHosts,
	}
	if o.Verbosity >= 1 {
		text.Detail = output.DetailFull
	}
	return text
}

// usesStdout reports whether an output was sent to standard output.
func usesStdout(outputs []Output) bool {
	return slices.ContainsFunc(outputs, func(out Output) bool { return out.Path == StdoutPath })
}

// checkOutputs refuses two outputs sent to the same place.
func checkOutputs(outputs []Output) error {
	seen := make(map[string]string)
	for _, out := range outputs {
		key := out.Path
		if key != StdoutPath {
			key = filepath.Clean(key)
		}
		if earlier, taken := seen[key]; taken {
			if key == StdoutPath {
				return usagef("standard output can carry only one format, but both %s and %s were sent to \"-\"", earlier, out.Format)
			}
			return usagef("the file %s was named for two outputs (%s and %s); give each its own file", output.EchoQuoted(out.Path), earlier, out.Format)
		}
		seen[key] = out.Format
	}
	return nil
}

// sorted returns a sorted copy of a port list without repeats.
func sorted(list []int) []int {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}
