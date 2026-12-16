package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// maxVerbosity is the most talkative level.
const maxVerbosity = 3

// parseInt reads a whole number between least and most.
func parseInt(v string, least, most int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%s is not a whole number", output.EchoQuoted(v))
	}
	if n < least || n > most {
		return 0, fmt.Errorf("%d is outside %d to %d", n, least, most)
	}
	return n, nil
}

// parseSpan reads a length of time: a number with a unit as Go writes
// durations (500ms, 2s, 1m30s, 2h), or a bare number of seconds (30, 1.5).
func parseSpan(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if seconds, err := strconv.ParseFloat(v, 64); err == nil {
		if seconds < 0 || seconds > maxSpanSeconds {
			return 0, fmt.Errorf("%s is not a sensible length of time", output.EchoQuoted(v))
		}
		return time.Duration(seconds * float64(time.Second)), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s is not a length of time; write for example 500ms, 2s, 5m or a number of seconds", output.EchoQuoted(v))
	}
	if d < 0 {
		return 0, errors.New("a length of time cannot be negative")
	}
	return d, nil
}

// maxSpanSeconds bounds a bare number of seconds: about a year.
const maxSpanSeconds = 366 * 24 * 3600

// parseSwitch reads the value of a flag: nothing means on, and a long form
// may say =true or =false.
func parseSwitch(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "", "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	}
	return false, fmt.Errorf("%s is neither true nor false", output.EchoQuoted(v))
}

// on returns an apply function for a plain flag that sets one field.
func on(field func(o *Options) *bool) func(*Options, string) error {
	return func(o *Options, v string) error {
		b, err := parseSwitch(v)
		if err != nil {
			return err
		}
		*field(o) = b
		return nil
	}
}

// choose returns an apply function for a flag that picks one of several
// behaviours rather than switching something on or off. It may be given or
// left out; "=false" has no meaning for it and is refused, never ignored.
func choose(pick func(o *Options)) func(*Options, string) error {
	return func(o *Options, v string) error {
		b, err := parseSwitch(v)
		if err != nil {
			return err
		}
		if !b {
			return errors.New("is either given or left out; it has no opposite to switch to")
		}
		pick(o)
		return nil
	}
}

// alwaysOn is the default stated for an option that only names what
// RaadMap does in any case.
const alwaysOn = "always on"

// always returns an apply function for a flag that states what RaadMap
// does in any case, accepted so existing command lines keep working. what
// completes the sentence "RaadMap always ...". Asking for the opposite is
// refused, never ignored.
func always(what string) func(*Options, string) error {
	return func(_ *Options, v string) error {
		b, err := parseSwitch(v)
		if err != nil {
			return err
		}
		if !b {
			return fmt.Errorf("cannot be switched off: RaadMap always %s", what)
		}
		return nil
	}
}

// number returns an apply function that reads a whole number into a
// setting.
func number(field func(o *Options) *setting[int], least, most int) func(*Options, string) error {
	return func(o *Options, v string) error {
		n, err := parseInt(v, least, most)
		if err != nil {
			return err
		}
		field(o).set(n)
		return nil
	}
}

// span returns an apply function that reads a length of time into a
// setting. zeroOK says whether zero is a meaningful value.
func span(field func(o *Options) *setting[time.Duration], zeroOK bool) func(*Options, string) error {
	return func(o *Options, v string) error {
		d, err := parseSpan(v)
		if err != nil {
			return err
		}
		if d == 0 && !zeroOK {
			return errors.New("must be more than zero")
		}
		field(o).set(d)
		return nil
	}
}

// list returns an apply function that adds a value to a list.
func list(field func(o *Options) *[]string) func(*Options, string) error {
	return func(o *Options, v string) error {
		*field(o) = append(*field(o), v)
		return nil
	}
}

// parseTiming reads a timing template: its number, RaadMap's name for it,
// or the name other tools use for the same number.
func parseTiming(v string) (int, error) {
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n >= len(templates) {
			return 0, fmt.Errorf("timing template %d does not exist; use 0 to %d", n, len(templates)-1)
		}
		return n, nil
	}
	name := strings.ToLower(v)
	for _, t := range templates {
		if name == t.Name || name == t.Alias {
			return t.Number, nil
		}
	}
	return 0, fmt.Errorf("%s is not a timing template; use 0 to %d or a name (%s)", output.EchoQuoted(v), len(templates)-1, templateNames())
}

// Depth names for -depth.
const (
	depthNameLight    = "light"
	depthNameStandard = "standard"
	depthNameFull     = "full"
)

// parseDepth reads an identification depth by name.
func parseDepth(v string) (Depth, error) {
	switch strings.ToLower(v) {
	case depthNameLight:
		return DepthLight, nil
	case depthNameStandard:
		return DepthStandard, nil
	case depthNameFull:
		return DepthFull, nil
	}
	return 0, fmt.Errorf("%s is not a depth; use %s, %s or %s", output.EchoQuoted(v), depthNameLight, depthNameStandard, depthNameFull)
}

// Bounds of the 0 to 9 intensity scale other tools use for identification
// depth, and where RaadMap's three depths fall on it.
const (
	intensityMin       = 0
	intensityMax       = 9
	intensityLightMax  = 2
	intensityFullFirst = 9
)

// depthForIntensity maps the 0 to 9 scale onto RaadMap's three depths.
func depthForIntensity(n int) Depth {
	switch {
	case n <= intensityLightMax:
		return DepthLight
	case n >= intensityFullFirst:
		return DepthFull
	default:
		return DepthStandard
	}
}
