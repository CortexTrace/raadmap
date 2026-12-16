package main

import (
	"strings"
	"testing"
)

// This file holds the page on the database to one plain statement of what
// the recorded answers are. A reader who finds replies of other programs
// stored in the repository is owed the answer to three questions in one
// place: what they are, where they came from and why they are kept, and
// whether any of those programs' code came with them.

// databasePage is the page that describes the database and its records.
const databasePage = "docs/DATABASE.md"

// recordedAnswersFacts are the things the statement says, each as the
// words the page uses for it.
var recordedAnswersFacts = []string{
	"The recorded answers",                           // what the statement is about
	"short network replies",                          // what they are
	"captured from programs run on our own machines", // where they came from
	"so that the tests can check",                    // why they are kept
	"none of those programs' code is in RaadMap",     // what did not come with them
}

// paragraphsOf returns the paragraphs of a page, each on one line with
// single spaces, so a statement is found however its lines are broken.
func paragraphsOf(page string) []string {
	var paragraphs []string
	for _, block := range strings.Split(page, "\n\n") {
		if words := strings.Fields(block); len(words) > 0 {
			paragraphs = append(paragraphs, strings.Join(words, " "))
		}
	}
	return paragraphs
}

// statesAll reports whether a paragraph holds every one of the facts.
func statesAll(paragraph string, facts []string) bool {
	for _, fact := range facts {
		if !strings.Contains(paragraph, fact) {
			return false
		}
	}
	return true
}

// TestTheDatabasePageSaysWhatTheRecordedAnswersAre reads the page and
// fails unless exactly one paragraph of it, of a single sentence, says all
// of recordedAnswersFacts.
func TestTheDatabasePageSaysWhatTheRecordedAnswersAre(t *testing.T) {
	var found []string
	for _, paragraph := range paragraphsOf(readPaper(t, databasePage)) {
		if statesAll(paragraph, recordedAnswersFacts) {
			found = append(found, paragraph)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s has %d paragraph(s) that say what the recorded answers are, want one that holds all of:\n%s",
			databasePage, len(found), strings.Join(recordedAnswersFacts, "\n"))
	}
	if sentences := strings.Count(found[0], ". ") + 1; sentences != 1 {
		t.Errorf("the statement runs to %d sentences, want one plain line:\n%s", sentences, found[0])
	}
}
