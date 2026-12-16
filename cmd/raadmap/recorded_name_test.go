package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// This file keeps the name the first observations were recorded under to
// the places a recorded answer carries it. RaadMap was never published under
// that name, so no user has a folder, a file or a habit that goes by it,
// and no program, page or message has a reason to mention it. A record is
// kept as it was received, and so still shows the name where an answer
// repeats it (docs/DATABASE.md, the row of db/observations).

const (
	// recordedName is the word those answers carry: the observed
	// containers were given host names made with it (mail.tracemap.test),
	// and a service repeats what the probes of the time sent.
	recordedName = "tracemap"
	// recordsFolder holds the records, which are never edited.
	recordsFolder = "db/observations/"
)

// quotesRecordedAnswers names the files outside the records that may carry
// the recorded name, each with its reason: it quotes a recorded answer, or
// it is the one sentence that explains why the records show the name.
var quotesRecordedAnswers = map[string]string{
	"db/observation_answers_test.go":    "the test of what each recorded answer is read as quotes the answers",
	"db/postfix.yaml":                   "the source of a fingerprint quotes the recorded greeting",
	"docs/DATABASE.md":                  "the row of db/observations explains why the records show the name",
	"cmd/raadmap/recorded_name_test.go": "this test names the word it looks for",
}

// carriesRecordedName reports whether a text holds the recorded name, in
// any capitals.
func carriesRecordedName(text string) bool {
	return strings.Contains(strings.ToLower(text), recordedName)
}

// TestTheRecordedNameStaysInTheRecordedAnswers reads every file of the
// repository and fails where the recorded name stands outside the records
// and the few files that quote them. The files are the tree's own
// (treeFiles), never a list, so a file added tomorrow is held like the rest.
// A file of the list that no longer carries the name fails too, so the list
// cannot outlive its reasons.
func TestTheRecordedNameStaysInTheRecordedAnswers(t *testing.T) {
	carried := make(map[string]bool)
	inRecords := 0
	for _, name := range treeFiles(t, repositoryRoot) {
		if !carriesRecordedName(readPaper(t, name)) {
			continue
		}
		switch _, quotes := quotesRecordedAnswers[name]; {
		case strings.HasPrefix(name, recordsFolder):
			inRecords++
		case quotes:
			carried[name] = true
		default:
			t.Errorf("%s carries the name the first observations were recorded under. "+
				"RaadMap was never published under it: only a recorded answer, and a file that quotes one, may show it", name)
		}
	}
	if inRecords == 0 {
		t.Errorf("no record under %s carries the recorded name: this test reads too little, or looks for the wrong word", recordsFolder)
	}
	for _, name := range slices.Sorted(maps.Keys(quotesRecordedAnswers)) {
		if !carried[name] {
			t.Errorf("%s is listed as carrying the recorded name (%s) and does not: take it off the list", name, quotesRecordedAnswers[name])
		}
	}
}

// TestTheLookForTheRecordedNameSeesEveryCapital holds the check itself: the
// name is found in lower case, with capitals and inside a longer word, and
// not in the present name or in the address of the repository.
func TestTheLookForTheRecordedNameSeesEveryCapital(t *testing.T) {
	for text, want := range map[string]bool{
		"220 mail." + recordedName + ".test ESMTP":                     true,
		"dc=" + strings.ToUpper(recordedName) + ",dc=test":             true,
		strings.ToUpper(recordedName[:1]) + recordedName[1:] + "/vuln": true,
		"raadmap/vuln":                   false,
		"github.com/cortextrace/raadmap": false,
	} {
		if got := carriesRecordedName(text); got != want {
			t.Errorf("carriesRecordedName(%q) = %t, want %t", text, got, want)
		}
	}
}
