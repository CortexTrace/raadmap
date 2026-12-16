package doclab

import (
	"slices"
	"strings"
	"testing"
)

// refusedLines returns the lines Refused reports for a page, as the page
// has them.
func refusedLines(page string) []string {
	lines := strings.Split(page, "\n")
	var reported []string
	for _, refusal := range Refused(page) {
		reported = append(reported, lines[refusal.Line-1])
	}
	return reported
}

// TestRefusedFindsOutputNobodyHoldsToARun checks that, of the blocks of
// examplePage, only the block of output with no marker is reported.
func TestRefusedFindsOutputNobodyHoldsToARun(t *testing.T) {
	refused := Refused(examplePage)
	if len(refused) != 1 {
		t.Fatalf("Refused = %+v, want the one block written by hand", refused)
	}
	if got := strings.Split(examplePage, "\n")[refused[0].Line-1]; got != "```text" {
		t.Errorf("Refused points at line %d, %q", refused[0].Line, got)
	}
	if !strings.Contains(refused[0].Reason, "not the block of an example") {
		t.Errorf("the reason does not say what is wrong: %q", refused[0].Reason)
	}
}

// TestRefusedReportsABlockUnderAMisspeltMarker checks that a comment which
// only looks like a marker does not pass for one: the block under it is
// held to no run, so it is reported, whichever part of the example is
// spelt wrongly.
func TestRefusedReportsABlockUnderAMisspeltMarker(t *testing.T) {
	const block = "```text\nwritten by hand\n```\n"
	for what, page := range map[string]string{
		"a marker with no colon":                "<!-- run raadmap one -->\n" + block + "<!-- /run -->\n",
		"a marker with no space before its end": "<!-- run: raadmap one-->\n" + block + "<!-- /run -->\n",
		"a marker whose first word is longer":   "<!-- running: raadmap one -->\n" + block + "<!-- /run -->\n",
		"a marker with an unknown option":       "<!-- run loudly: raadmap one -->\n" + block + "<!-- /run -->\n",
		"a marker in capitals":                  "<!-- RUN: raadmap one -->\n" + block + "<!-- /run -->\n",
		"a closing comment spelt wrongly":       "<!-- run: raadmap one -->\n" + block + "<!-- /ran -->\n",
		"no closing comment":                    "<!-- run: raadmap one -->\n" + block,
		"a line between the marker and block":   "<!-- run: raadmap one -->\n\n" + block + "<!-- /run -->\n",
	} {
		if got := refusedLines("Intro.\n\n" + page); len(got) != 1 || got[0] != "```text" {
			t.Errorf("%s: Refused reports the lines %q, want the one block under it", what, got)
		}
	}
	const whole = "Intro.\n\n<!-- run with no index: raadmap one -->\n" + block + "<!-- /run -->\n"
	if refused := Refused(whole); len(refused) != 0 {
		t.Errorf("Refused = %+v for an example spelt rightly, want none", refused)
	}
}

// handWritten is program output that no run printed: two lines of a port
// table, as somebody might type them into a page.
const handWritten = "PORT    STATE  SERVICE\n22/tcp  open   ssh\n"

// indented returns text with every line indented by a number of spaces.
func indented(text string, spaces int) string {
	margin := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return margin + strings.Join(lines, "\n"+margin) + "\n"
}

// quotedLines returns text as the lines of a quotation: each line after the
// mark of one and a space.
func quotedLines(text string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return "> " + strings.Join(lines, "\n> ") + "\n"
}

// TestRefusedTakesNoFencingForAnExcuse writes the same output by hand in
// every way a block can be set apart, and checks that each is refused, by
// its first line and with a reason that says what is wrong. The first four
// passed while only a block fenced as text, JSON or XML was looked at,
// those in a quotation and under a comment while neither was read, and
// those of HTML while only Markdown's own blocks were.
func TestRefusedTakesNoFencingForAnExcuse(t *testing.T) {
	for _, c := range []struct {
		what, page string
		// first is the first line of the block, as the page has it, and
		// reason is text the refusal must hold.
		first, reason string
	}{
		{"a fence that names no kind", "Intro.\n\n```\n" + handWritten + "```\n", "```", "does not say what it holds"},
		{"a kind these pages do not use", "Intro.\n\n```shell\n" + handWritten + "```\n", "```shell", `fenced as "shell"`},
		{"a fence of tildes", "Intro.\n\n~~~text\n" + handWritten + "~~~\n", "~~~text", "fenced with tildes"},
		{"an indented block", "Intro.\n\n" + indented(handWritten, 4) + "\nMore.\n", "    PORT    STATE  SERVICE", "an indented block"},

		{"a fence of tildes that names no kind", "~~~\n" + handWritten + "~~~\n", "~~~", "fenced with tildes"},
		{"a longer fence", "````text\n" + handWritten + "````\n", "````text", "not the block of an example"},
		{"a fence with words after its kind", "```text title=report\n" + handWritten + "```\n", "```text title=report", `fenced as "text title=report"`},
		{"a kind in capitals", "```TEXT\n" + handWritten + "```\n", "```TEXT", `fenced as "TEXT"`},
		{"a prompt nobody typed", "```console\n$ raadmap 127.0.0.1\n" + handWritten + "```\n", "```console", `fenced as "console"`},
		{"output fenced as commands", "```sh\n" + handWritten + "```\n", "```sh", `begins with "PORT"`},
		{"output under a command", "```sh\nraadmap 127.0.0.1\n" + handWritten + "```\n", "```sh", `line 2 of the block begins with "PORT"`},
		{"nothing but comments fenced as commands", "```sh\n# RaadMap scan started\n# RaadMap done\n```\n", "```sh", "holds no command"},
		{"output fenced as a synopsis", "```synopsis\n" + handWritten + "```\n", "```synopsis", `begins with "PORT"`},
		{"another program in a synopsis", "```synopsis\ngo test ./...\n```\n", "```synopsis", `begins with "go"`},
		{"output fenced as YAML", "```yaml\n" + handWritten + "```\n", "```yaml", "a single value"},
		{"a report fenced as YAML", "```yaml\nScan report for 127.0.0.1\nNot shown: 7 closed tcp ports\n```\n", "```yaml", "not a YAML file"},
		{"output fenced as Go", "```go\n" + handWritten + "```\n", "```go", "not Go source"},
		{"an empty block of Go", "```go\n```\n", "```go", "it is empty"},
		{"a block nothing closes", "Intro.\n\n```text\n" + handWritten, "```text", "not the block of an example"},
		{"a fenced block in a list", "1. A step.\n\n   ```text\n" + indented(handWritten, 3) + "   ```\n", "   ```text", "not the block of an example"},
		{"an indented block under a marker", "<!-- run: raadmap one -->\n" + indented(handWritten, 4) + "<!-- /run -->\n", "    PORT    STATE  SERVICE", "an indented block"},
		{"an indented block under a heading", "## Output\n" + indented(handWritten, 4), "    PORT    STATE  SERVICE", "an indented block"},
		{"an indented block in a list", "- An item.\n\n" + indented(handWritten, 6), "      PORT    STATE  SERVICE", "an indented block"},
		{"a block indented with a tab", "Intro.\n\n\tPORT STATE\n", "\tPORT STATE", "an indented block"},

		{"output in a quotation", "Intro.\n\n" + quotedLines("```text\n"+handWritten+"```"), "> ```text", "inside a quotation"},
		{"commands in a quotation", quotedLines("```sh\nraadmap 127.0.0.1\n```") + "\nAfter.\n", "> ```sh", "inside a quotation"},
		{"an example in a quotation", quotedLines("<!-- run: raadmap one -->\n```text\nanything\n```\n<!-- /run -->"), "> ```text", "inside a quotation"},
		{"an indented block in a quotation", "> Quoted.\n>\n" + quotedLines(indented(handWritten, 4)), ">     PORT    STATE  SERVICE", "inside a quotation"},
		{"a block in a quotation inside a quotation", quotedLines(quotedLines("```text\n" + handWritten + "```")), "> > ```text", "inside a quotation"},
		{"a block in a quotation that nothing closes", quotedLines("```text\n"+handWritten) + "\nAfter.\n", "> ```text", "inside a quotation"},
		{"a block in a quotation in a list", "1. An item.\n\n    > ```text\n    > PORT\n    > ```\n", "    > ```text", "inside a quotation"},
		{"an indented block of quoted lines", "Intro.\n\n    > PORT STATE\n    > 22/tcp open\n", "    > PORT STATE", "an indented block"},
		{"output written as comments under a command", "```sh\nraadmap 127.0.0.1\n# PORT    STATE  SERVICE\n# 22/tcp  open   ssh\n```\n", "```sh", "line 2 of the block is a comment with no command under it"},
		{"a comment parted from its command", "```sh\n# Scan it\n\nraadmap 127.0.0.1\n```\n", "```sh", "line 1 of the block is a comment with no command under it"},
		{"output under a comment that ends as a command goes on", "```sh\nraadmap one\n# as follows \\\n" + handWritten + "raadmap two\n```\n", "```sh", `line 3 of the block begins with "PORT"`},

		{"a block of HTML", "Intro.\n\n<pre>\n" + handWritten + "</pre>\n", "<pre>", "as it is typed (<pre>)"},
		{"code in a block of HTML", "<pre><code>\n" + handWritten + "</code></pre>\n", "<pre><code>", "as it is typed (<pre>)"},
		{"a block of HTML on one line", "Intro.\n\n<pre>PORT  STATE</pre>\n", "<pre>PORT  STATE</pre>", "as it is typed (<pre>)"},
		{"a block of HTML in capitals", "<PRE>\n" + handWritten + "</PRE>\n", "<PRE>", "as it is typed (<pre>)"},
		{"a block of HTML with an attribute", "<pre lang=\"text\">\n" + handWritten + "</pre>\n", "<pre lang=\"text\">", "as it is typed (<pre>)"},
		{"a block of HTML whose tag goes on", "<pre\n  class=\"report\">\n" + handWritten + "</pre>\n", "<pre", "as it is typed (<pre>)"},
		{"a block of HTML that nothing closes", "Intro.\n\n<pre>\n" + handWritten, "<pre>", "as it is typed (<pre>)"},
		{"a block of HTML after words", "The report: <pre>\n" + handWritten + "</pre>\n", "The report: <pre>", "as it is typed (<pre>)"},
		{"a block of HTML in a paragraph that goes on", "A paragraph\n      <pre>PORT</pre>\n", "      <pre>PORT</pre>", "as it is typed (<pre>)"},
		{"a block of HTML in a list", "1. A step.\n\n   <pre>\n" + indented(handWritten, 3) + "   </pre>\n", "   <pre>", "as it is typed (<pre>)"},
		{"a fenced block in a block of HTML", "<pre>\n```text\n" + handWritten + "```\n</pre>\n", "<pre>", "as it is typed (<pre>)"},
		{"an example in a block of HTML", "<pre>\n<!-- run: raadmap one -->\n```text\nanything\n```\n<!-- /run -->\n</pre>\n", "<pre>", "as it is typed (<pre>)"},
		{"an older element of HTML", "<xmp>\n" + handWritten + "</xmp>\n", "<xmp>", "as it is typed (<xmp>)"},
		{"another older element of HTML", "<listing>\n" + handWritten + "</listing>\n", "<listing>", "as it is typed (<listing>)"},
		{"an element of HTML that has no end", "<plaintext>\n" + handWritten, "<plaintext>", "as it is typed (<plaintext>)"},
		{"a box of text of a form", "<textarea rows=\"2\">\n" + handWritten + "</textarea>\n", "<textarea rows=\"2\">", "as it is typed (<textarea>)"},
		{"a block of HTML in a quotation", "Intro.\n\n" + quotedLines("<pre>\n"+handWritten+"</pre>"), "> <pre>", "inside a quotation"},
		{"a block of HTML on a later line of a quotation", "> Quoted.\n" + quotedLines("<pre>\n"+handWritten+"</pre>"), "> <pre>", "inside a quotation"},
		{"the tag of a block of HTML in inline code", "The element `<pre>` sets text apart.\n", "The element `<pre>` sets text apart.", "leave out its angle bracket"},
	} {
		refused := Refused(c.page)
		if len(refused) != 1 {
			t.Errorf("%s: Refused = %+v, want the one block", c.what, refused)
			continue
		}
		if got := strings.Split(c.page, "\n")[refused[0].Line-1]; got != c.first {
			t.Errorf("%s: Refused points at line %d, %q, want %q", c.what, refused[0].Line, got, c.first)
		}
		if !strings.Contains(refused[0].Reason, c.reason) {
			t.Errorf("%s: the reason is %q, want it to hold %q", c.what, refused[0].Reason, c.reason)
		}
	}
}

// TestRefusedLeavesInputAndProseAlone checks what must not be reported:
// input of each kind, and the shapes of prose that are indented without
// being a block.
func TestRefusedLeavesInputAndProseAlone(t *testing.T) {
	for what, page := range map[string]string{
		"commands with a comment and a blank line":  "```sh\n# Build it\ngo build ./cmd/raadmap\n\n./raadmap --version\n```\n",
		"a command with a variable set for it":      "```sh\nNVD_API_KEY=your-key raadmap vuln update\n```\n",
		"a command that goes on over lines":         "```sh\ngo run ./tools/observe \\\n  -image memcached:1.6-alpine \\\n  -out db/observations/memcached.yaml\n```\n",
		"commands in an item of a list":             "1. Record it:\n\n   ```sh\n   go run ./tools/observe \\\n     -port 11211\n   ```\n\n   Then read the file.\n",
		"a synopsis":                                "```synopsis\nraadmap [options] target [target ...]\nraadmap vuln <update|status|lookup> [flags]\n```\n",
		"a YAML mapping":                            "```yaml\nfamily: nginx\nobserved:\n  - image: nginx:1.27-alpine\n```\n",
		"a YAML list in an item of a list":          "2. Add the row:\n\n   ```yaml\n   - product: Eclipse Mosquitto\n     cpe: [a:eclipse:mosquitto]\n   ```\n",
		"Go statements":                             "```go\nindex, err := vuln.Open(dir) // may fail\nif err != nil {\n\tindex = nil\n}\n```\n",
		"Go declarations":                           "```go\n// Run runs it.\nfunc Run() error { return nil }\n```\n",
		"a paragraph that goes on, indented":        "A paragraph\n      that goes on, indented.\n",
		"an item that goes on, indented":            "- a **range**, with a start\n      and an end.\n",
		"a second paragraph of the tenth item":      "10. The tenth step.\n\n    Its second paragraph.\n",
		"a list inside a list":                      "- outer\n  - inner\n    goes on\n\n    a second paragraph of inner\n\n  a second paragraph of outer\n",
		"a list inside a numbered list":             "1. outer\n\n    - inner, indented by four\n",
		"a line of prose that opens with code":      "```sh``` is the fence of a block of commands.\n",
		"prose after a block and a list":            "- item\n\n```sh\nraadmap 127.0.0.1\n```\n\nBack at the margin.\n",
		"two lines of comment over one command":     "```sh\n# First this,\n# then that.\nraadmap one\n```\n",
		"a quotation of prose":                      "> A note,\n> on two lines, with `code`.\n\nAfter.\n",
		"a quotation that goes on, indented":        "> A note\n      that goes on, indented.\n",
		"a list in a quotation":                     "> - item\n>   goes on\n>\n>   a second paragraph of the item\n",
		"a quotation in an item of a list":          "1. An item.\n\n    > Quoted in the item,\n    > on two lines.\n",
		"an element of HTML named with no bracket":  "A `pre` element, or pre, sets its text apart.\n",
		"a longer name than an element of HTML":     "<preview> is no element, and <pre-wrap> is none.\n",
		"a closing tag with nothing to close":       "Text.\n\n</pre>\n",
		"the tag of an element in a block of Go":    "```go\nconst opening = \"<pre>\"\n```\n",
		"the tag of an element in an example":       "<!-- run: raadmap one -->\n```text\n<pre>\n```\n<!-- /run -->\n",
		"an example, with a block of commands near": "<!-- run: raadmap one -->\n```text\nanything\n```\n<!-- /run -->\n\n```sh\nraadmap one\n```\n",
	} {
		if refused := Refused(page); len(refused) != 0 {
			t.Errorf("%s: Refused = %+v, want nothing", what, refused)
		}
	}
}

// TestABlockOfHTMLEndsWithItsClosingTag checks that a block of HTML takes
// no more of the page than its own lines: what stands inside it is not
// reported a second time, and a block after its closing tag is judged on
// its own.
func TestABlockOfHTMLEndsWithItsClosingTag(t *testing.T) {
	const fenced = "```text\n" + handWritten + "```\n"
	page := "<pre>\n" + fenced + "</pre>\n\n" + fenced + "\n> <pre>\n> PORT\n\n" + fenced
	want := []string{"<pre>", "```text", "> <pre>", "```text"}
	if got := refusedLines(page); !slices.Equal(got, want) {
		t.Errorf("Refused reports the lines %q, want %q", got, want)
	}
}

// TestProseLeavesOutEveryFencedBlock checks that Prose keeps the running
// text and drops what stands between fences, in a list and under tildes as
// well, and keeps the paragraphs around a block apart.
func TestProseLeavesOutEveryFencedBlock(t *testing.T) {
	const page = "Before `code`.\n```text\nshown one\n```\nBetween.\n\n1. A step:\n\n   ```sh\n   shown two\n   ```\n\n~~~\nshown three\n~~~\nAfter.\n"
	const want = "Before `code`.\n\nBetween.\n\n1. A step:\n\n\n\n\nAfter.\n"
	if got := Prose(page); got != want {
		t.Errorf("Prose = %q, want %q", got, want)
	}
}
