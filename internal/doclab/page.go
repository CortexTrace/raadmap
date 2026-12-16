package doclab

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// This file reads the examples of program output off a documentation page
// and holds each to what its command prints.
//
// An example is a fenced block between two comments. The first names the
// command and the second closes the example:
//
//	<!-- run: raadmap vuln lookup OpenSSH 9.6p1 -->
//	```text
//	(what the command printed on standard output)
//	```
//	<!-- /run -->
//
// Options may stand between "run" and the colon, separated by commas:
//
//	with no index      the command finds no vulnerability index
//	on the scripted network
//	                   the command runs on the laboratory's scripted local
//	                   network (network.go) and not on this machine's own
//	file NAME          the block shows the file NAME the command wrote, in
//	                   place of what it printed
//	from "TEXT"        the block begins at the first line that holds TEXT
//	to "TEXT"          the block ends with the first line, at or after its
//	                   beginning, that holds TEXT
//
// for example
//
//	<!-- run file scan.xml: raadmap -n -oA scan 127.0.0.1 -->
//	<!-- run from "PORT", to "20022/tcp": raadmap -n --reason 127.0.0.1 -->
//	<!-- run on the scripted network: raadmap -n --discovery-passes 1 --local-network 192.0.2.1-5 -->

// Example is one example of program output on a page.
type Example struct {
	// Command is the command line the marker names, as a person types it.
	Command string
	// NoIndex reports that the command is run with no vulnerability index
	// to find.
	NoIndex bool
	// Scripted reports that the command is run on the laboratory's scripted
	// local network.
	Scripted bool
	// File names the file the block shows, of those the command wrote.
	// Empty means the block shows standard output.
	File string
	// From and To bound the part of the output the block shows; see the
	// options above. Empty means from the first line, or to the last.
	From, To string
	// Shown is what the page shows inside the block.
	Shown string
}

// Outdated is an example whose page no longer shows what its command gives.
type Outdated struct {
	// Example is the example as the page has it.
	Example Example
	// Fresh is what the block should show.
	Fresh string
}

// exampleMarker finds one example. Its groups are the options, the command,
// the line that opens the fenced block, and what the block shows.
var exampleMarker = regexp.MustCompile("(?s)<!-- run([^:\n]*): ([^\n]+?) -->\n(```[a-z]*)\n(.*?)```\n<!-- /run -->")

// The options of a marker.
var (
	optionNoIndex  = regexp.MustCompile(`^with no index$`)
	optionScripted = regexp.MustCompile(`^on the scripted network$`)
	optionFile     = regexp.MustCompile(`^file (\S+)$`)
	optionFrom     = regexp.MustCompile(`^from "([^"]+)"$`)
	optionTo       = regexp.MustCompile(`^to "([^"]+)"$`)
)

// parseExample turns one match of exampleMarker into an Example.
func parseExample(groups []string) (Example, error) {
	example := Example{Command: groups[2], Shown: groups[4]}
	for _, option := range strings.Split(groups[1], ",") {
		option = strings.TrimSpace(option)
		switch {
		case option == "":
		case optionNoIndex.MatchString(option):
			example.NoIndex = true
		case optionScripted.MatchString(option):
			example.Scripted = true
		case optionFile.MatchString(option):
			example.File = optionFile.FindStringSubmatch(option)[1]
		case optionFrom.MatchString(option):
			example.From = optionFrom.FindStringSubmatch(option)[1]
		case optionTo.MatchString(option):
			example.To = optionTo.FindStringSubmatch(option)[1]
		default:
			return Example{}, fmt.Errorf("the example of %q has an option this package does not know: %q", example.Command, option)
		}
	}
	return example, nil
}

// Examples returns the examples a page holds, in the order they appear.
func Examples(page string) ([]Example, error) {
	var examples []Example
	for _, groups := range exampleMarker.FindAllStringSubmatch(page, -1) {
		example, err := parseExample(groups)
		if err != nil {
			return nil, err
		}
		examples = append(examples, example)
	}
	return examples, nil
}

// Part returns the part of output the example shows: all of it, or the
// lines From and To bound, always ending with the end of a line. It fails
// when a bound names text the output does not hold, so that a marker cannot
// go on matching nothing.
func (e Example) Part(output string) (string, error) {
	if output != "" && !strings.HasSuffix(output, "\n") {
		// A block's closing fence stands on a line of its own.
		output += "\n"
	}
	start := 0
	if e.From != "" {
		at := strings.Index(output, e.From)
		if at < 0 {
			return "", fmt.Errorf("the output of %q has no line holding %q", e.Command, e.From)
		}
		start = strings.LastIndex(output[:at], "\n") + 1
	}
	if e.To == "" {
		return output[start:], nil
	}
	at := strings.Index(output[start:], e.To)
	if at < 0 {
		return "", fmt.Errorf("the output of %q has no line holding %q at or after its first line shown", e.Command, e.To)
	}
	end := start + at
	return output[start : end+strings.Index(output[end:], "\n")+1], nil
}

// Check holds every example of the page at path to what its command gives.
// produce returns what an example's command printed, or the file it names;
// Check cuts the part the example shows. same reports whether what the page
// shows and a fresh run agree; nil asks for the same text.
//
// It returns the number of examples found and those that are out of date.
// With update set it rewrites them on the page and reports none. It then
// rewrites every other example of the same run as well, so that the blocks
// one command gave never show two different runs side by side.
func Check(path string, produce func(Example) (string, error), same func(shown, fresh string) bool, update bool) (found int, outdated []Outdated, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, nil, err
	}
	if same == nil {
		same = func(shown, fresh string) bool { return shown == fresh }
	}
	page := string(raw)
	// fresh holds what each block should show, in the order of the page,
	// and rerun the runs that have a block out of date.
	var fresh []string
	rerun := map[string]bool{}
	for _, groups := range exampleMarker.FindAllStringSubmatch(page, -1) {
		example, err := parseExample(groups)
		if err != nil {
			return found, nil, fmt.Errorf("%s: %w", path, err)
		}
		output, err := produce(example)
		if err != nil {
			return found, nil, fmt.Errorf("%s: %w", path, err)
		}
		part, err := example.Part(output)
		if err != nil {
			return found, nil, fmt.Errorf("%s: %w", path, err)
		}
		found++
		fresh = append(fresh, part)
		if !same(example.Shown, part) {
			outdated = append(outdated, Outdated{Example: example, Fresh: part})
			rerun[example.Run()] = true
		}
	}
	if !update || len(outdated) == 0 {
		return found, outdated, nil
	}
	next := 0
	rewritten := exampleMarker.ReplaceAllStringFunc(page, func(block string) string {
		// parseExample succeeded on this block in the loop above.
		example, _ := parseExample(exampleMarker.FindStringSubmatch(block))
		part := fresh[next]
		next++
		if !rerun[example.Run()] {
			return block
		}
		// The block's text is the last thing before its closing fence.
		closing := "```\n<!-- /run -->"
		return strings.TrimSuffix(block, example.Shown+closing) + part + closing
	})
	return found, nil, os.WriteFile(path, []byte(rewritten), 0o644)
}

// Run names the run an example is a part of: its command, whether it had an
// index, and whether it ran on the scripted network. Two examples of one
// run show the same moment.
func (e Example) Run() string {
	return fmt.Sprintf("%s (no index: %t, scripted network: %t)", e.Command, e.NoIndex, e.Scripted)
}

// fenceGroup is the group of exampleMarker that holds the line which opens
// an example's block.
const fenceGroup = 3

// exampleFences returns the line numbers of the lines that open the block
// of an example, for every example on the page that parseExample can read.
func exampleFences(page string) map[int]bool {
	held := map[int]bool{}
	for _, at := range exampleMarker.FindAllStringSubmatchIndex(page, -1) {
		if _, err := parseExample(groupsAt(page, at)); err != nil {
			continue
		}
		opening := at[2*fenceGroup]
		held[strings.Count(page[:opening], "\n")+1] = true
	}
	return held
}

// groupsAt returns the text of each group of one match, from the offsets
// the regular expression gave for it.
func groupsAt(page string, at []int) []string {
	groups := make([]string, len(at)/2)
	for i := range groups {
		groups[i] = page[at[2*i]:at[2*i+1]]
	}
	return groups
}
