package main

import (
	"io"
	"strings"

	"github.com/cortextrace/raadmap/internal/completion"
	"github.com/cortextrace/raadmap/internal/manual"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// This file holds the two commands that print what a package installs
// beside the program: a shell's completion script and the manual page.
// Both are generated from the option table, so what they print always
// describes the program that printed it. Each is RaadMap's own text from
// the first word to the last, and leaves through the one writer every line
// of the command leaves through (internal/terminal). The help text does not list them:
// a person who installed a package already has both files, and the
// commands are for the person who installs by hand or builds a package
// (docs/PACKAGING.md).

// The first words that hand the command line to these commands.
const (
	// completionCommand prints a shell's completion script.
	completionCommand = "completion"
	// manualCommand prints the manual page.
	manualCommand = "man"
)

// printCompletion prints the completion script of the shell named by the
// one argument, and returns the exit code.
func printCompletion(args []string, stdout, stderr io.Writer) int {
	shells := strings.Join(completion.Shells(), ", ")
	if len(args) != 1 {
		terminal.WriteLines(stderr, programName+": "+completionCommand+" takes one shell: "+shells)
		return exitUsage
	}
	script, err := completion.Script(args[0])
	if err != nil {
		terminal.WriteLines(stderr, programName+": "+err.Error())
		return exitUsage
	}
	terminal.WriteText(stdout, script)
	return exitOK
}

// printManual prints the manual page as roff source, which the man program
// reads, and returns the exit code.
func printManual(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		terminal.WriteLines(stderr, programName+": "+manualCommand+" takes no argument; it prints the manual page")
		return exitUsage
	}
	terminal.WriteText(stdout, manual.Page())
	return exitOK
}
