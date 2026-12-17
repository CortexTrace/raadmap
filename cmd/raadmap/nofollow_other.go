//go:build !unix

package main

// This file holds the parts of opening a results file that differ by
// system, for systems outside the Unix family such as Windows, whose
// folders carry no Unix mode: a results file is opened as named.

import "os"

// noFollow adds nothing to the open flags on these systems.
const noFollow = 0

// sharedFolder reports no folder as shared on these systems, whose access
// rules the Unix mode bits do not describe.
func sharedFolder(os.FileInfo) bool { return false }
