package doclab

import (
	"bufio"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/vuln"
)

// dialWait bounds one connection of a test to a stand-in.
const dialWait = 5 * time.Second

// startLab starts the stand-ins for one test.
func startLab(t *testing.T) {
	t.Helper()
	lab, err := Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lab.Close)
}

// firstLine connects to a stand-in, sends say when it is not empty, and
// returns the first line of the answer.
func firstLine(t *testing.T, conn net.Conn, say string) string {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialWait))
	if say != "" {
		if _, err := conn.Write([]byte(say)); err != nil {
			t.Fatal(err)
		}
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the stand-in's answer: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

// dial connects to a port of the laboratory.
func dial(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", hostPort(port), dialWait)
	if err != nil {
		t.Fatalf("port %d: %v", port, err)
	}
	return conn
}

// TestStandInsAnswerAndIdlePortsRefuse checks each stand-in's first words
// and that the ports meant to have nothing behind them refuse a connection.
func TestStandInsAnswerAndIdlePortsRefuse(t *testing.T) {
	startLab(t)
	if got, want := firstLine(t, dial(t, PortSSH), ""), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"; got != want {
		t.Errorf("the SSH stand-in greets %q, want %q", got, want)
	}
	if got, want := firstLine(t, dial(t, PortMail), ""), strings.TrimRight(mailGreeting, "\r\n"); got != want {
		t.Errorf("the mail stand-in greets %q, want %q", got, want)
	}
	if got, want := firstLine(t, dial(t, PortShop), "GET / HTTP/1.1\r\nHost: lab\r\n\r\n"), "HTTP/1.1 200 OK"; got != want {
		t.Errorf("the unnamed application answers %q, want %q", got, want)
	}
	if got, want := firstLine(t, dial(t, PortShop), "not a request\r\n\r\n"), "HTTP/1.1 400 Bad Request"; got != want {
		t.Errorf("the unnamed application answers another protocol with %q, want %q", got, want)
	}
	// The stand-in's certificate signs itself, so the test does not verify it.
	secure := tls.Client(dial(t, PortWeb), &tls.Config{InsecureSkipVerify: true})
	if got, want := firstLine(t, secure, "GET / HTTP/1.1\r\nHost: lab\r\n\r\n"), "HTTP/1.1 403 Forbidden"; got != want {
		t.Errorf("the application behind the front server answers %q, want %q", got, want)
	}
	for _, port := range idlePorts() {
		if conn, err := net.DialTimeout("tcp", hostPort(port), dialWait); err == nil {
			conn.Close()
			t.Errorf("port %d accepted a connection; it must have nothing behind it", port)
		}
	}
}

// TestMailStandInAnswersTheCapabilityQuestion checks the conversation the
// scanner has with a mail server: the greeting, EHLO and QUIT.
func TestMailStandInAnswersTheCapabilityQuestion(t *testing.T) {
	startLab(t)
	conn := dial(t, PortMail)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialWait))
	answers := bufio.NewReader(conn)
	read := func(until string) string {
		var got strings.Builder
		for {
			line, err := answers.ReadString('\n')
			if err != nil {
				t.Fatalf("after %q: %v", got.String(), err)
			}
			got.WriteString(line)
			if strings.HasPrefix(line, until) {
				return got.String()
			}
		}
	}
	read("220 ")
	if _, err := conn.Write([]byte("EHLO scanner.test\r\n")); err != nil {
		t.Fatal(err)
	}
	if got := read("250 "); got != mailHello {
		t.Errorf("the reply to EHLO is %q, want %q", got, mailHello)
	}
	if _, err := conn.Write([]byte("QUIT\r\n")); err != nil {
		t.Fatal(err)
	}
	if got := read("221 "); got != mailBye {
		t.Errorf("the reply to QUIT is %q, want %q", got, mailBye)
	}
}

// TestRecordedSSHIsTheParsersRecording holds the exchange the SSH stand-in
// sends equal to the recording the SSH parser is tested on, so the claim
// that it was recorded from a real server rests on one file.
func TestRecordedSSHIsTheParsersRecording(t *testing.T) {
	original, err := os.ReadFile(filepath.Join("..", "probe", "sshmsg", "testdata", "openssh-9.6p1-ubuntu-24.04.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if recordedSSH != string(original) {
		t.Error("testdata/openssh-9.6p1-ubuntu-24.04.txt differs from the recording in internal/probe/sshmsg/testdata")
	}
}

// TestBuildIndexIsTheSameOnEveryRun builds the recorded index twice and
// checks its stamp and its size.
func TestBuildIndexIsTheSameOnEveryRun(t *testing.T) {
	var sizes []int
	for range 2 {
		dir := filepath.Join(t.TempDir(), "index")
		if err := BuildIndex(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
		index, err := vuln.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !index.Manifest.Built.Equal(Built) {
			t.Errorf("the index is stamped %s, want %s", index.Manifest.Built, Built)
		}
		sizes = append(sizes, index.Manifest.Vulnerabilities)
	}
	if sizes[0] != sizes[1] || sizes[0] < recordedAtLeast {
		t.Errorf("the two builds hold %d and %d records, want the same number and at least %d", sizes[0], sizes[1], recordedAtLeast)
	}
}

// recordedAtLeast is the least number of records the recorded index holds:
// enough for one of every kind of entry the documentation explains.
const recordedAtLeast = 12

// examplePage is a page with three examples and one block nobody marked.
const examplePage = "Intro.\n\n" +
	"<!-- run: raadmap one -->\n```text\nold\n```\n<!-- /run -->\n\n" +
	"<!-- run with no index, from \"b\", to \"c\": raadmap two -->\n```text\nb\nc\n```\n<!-- /run -->\n\n" +
	"<!-- run file out.json: raadmap three -->\n```json\n{}\n```\n<!-- /run -->\n\n" +
	"```sh\nraadmap four\n```\n\n```text\nwritten by hand\n```\n"

// TestExamplesReadsMarkersAndOptions checks what Examples makes of a page.
func TestExamplesReadsMarkersAndOptions(t *testing.T) {
	examples, err := Examples(examplePage)
	if err != nil {
		t.Fatal(err)
	}
	want := []Example{
		{Command: "raadmap one", Shown: "old\n"},
		{Command: "raadmap two", NoIndex: true, From: "b", To: "c", Shown: "b\nc\n"},
		{Command: "raadmap three", File: "out.json", Shown: "{}\n"},
	}
	if len(examples) != len(want) {
		t.Fatalf("found %d examples, want %d: %+v", len(examples), len(want), examples)
	}
	for i := range want {
		if examples[i] != want[i] {
			t.Errorf("example %d = %+v, want %+v", i, examples[i], want[i])
		}
	}
	if _, err := Examples("<!-- run loudly: raadmap -->\n```text\n```\n<!-- /run -->"); err == nil {
		t.Error("an option nobody defined must be refused, not ignored")
	}
}

// TestAnExampleMayAskForTheScriptedNetwork checks the option that runs an
// example's command on the scripted local network, alone and beside
// another, and that such a run is a run of its own: the same command on
// this machine shows another moment.
func TestAnExampleMayAskForTheScriptedNetwork(t *testing.T) {
	const page = "<!-- run on the scripted network, file out.grep: raadmap five -->\n```text\nup\n```\n<!-- /run -->\n\n" +
		"<!-- run: raadmap five -->\n```text\ndown\n```\n<!-- /run -->\n"
	examples, err := Examples(page)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Example{Command: "raadmap five", Scripted: true, File: "out.grep", Shown: "up\n"}); len(examples) != 2 || examples[0] != want {
		t.Fatalf("examples = %+v, want the first to be %+v", examples, want)
	}
	if examples[0].Run() == examples[1].Run() {
		t.Errorf("a run on the scripted network and one on this machine are named alike: %q", examples[0].Run())
	}
}

// TestPartCutsTheLinesAnExampleShows checks the bounds of an example.
func TestPartCutsTheLinesAnExampleShows(t *testing.T) {
	output := "a 1\nb 2\nc 3\nd 4"
	for _, c := range []struct {
		from, to, want string
	}{
		{"", "", "a 1\nb 2\nc 3\nd 4\n"},
		{"2", "", "b 2\nc 3\nd 4\n"},
		{"b", "3", "b 2\nc 3\n"},
		{"", "b", "a 1\nb 2\n"},
		{"d", "4", "d 4\n"},
	} {
		got, err := Example{From: c.from, To: c.to}.Part(output)
		if err != nil || got != c.want {
			t.Errorf("from %q to %q: %q, %v; want %q", c.from, c.to, got, err, c.want)
		}
	}
	for _, missing := range []Example{{From: "z"}, {To: "z"}, {From: "c", To: "a"}} {
		if got, err := missing.Part(output); err == nil {
			t.Errorf("%+v: got %q; a bound the output does not hold must be an error", missing, got)
		}
	}
}

// TestCheckReportsAndRewritesWhatIsOutOfDate runs Check on a page whose
// first example is out of date: without update it reports it and leaves
// the page alone, and with update it rewrites that block and no other.
func TestCheckReportsAndRewritesWhatIsOutOfDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PAGE.md")
	if err := os.WriteFile(path, []byte(examplePage), 0o644); err != nil {
		t.Fatal(err)
	}
	produce := func(example Example) (string, error) {
		return map[string]string{"raadmap one": "new\n", "raadmap two": "a\nb\nc\nd\n", "raadmap three": "{}\n"}[example.Command], nil
	}
	found, outdated, err := Check(path, produce, nil, false)
	if err != nil || found != 3 || len(outdated) != 1 || outdated[0].Example.Command != "raadmap one" || outdated[0].Fresh != "new\n" {
		t.Fatalf("Check found %d, reported %+v, %v; want 3 found and the first reported", found, outdated, err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != examplePage {
		t.Error("Check changed the page without being asked to")
	}
	if _, outdated, err = Check(path, produce, nil, true); err != nil || len(outdated) != 0 {
		t.Fatalf("Check with update reported %+v, %v", outdated, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(examplePage, "```text\nold\n```", "```text\nnew\n```", 1); string(raw) != want {
		t.Errorf("the page after an update:\n%s\nwant:\n%s", raw, want)
	}
	same := func(string, string) bool { return true }
	if _, outdated, _ = Check(path, func(Example) (string, error) { return "b\nc\nelse\n", nil }, same, false); len(outdated) != 0 {
		t.Errorf("Check reported %+v although the comparison it was given accepts everything", outdated)
	}
}

// TestCheckRewritesEveryBlockOfARunTogether checks that an update which
// finds one block of a run out of date rewrites the run's other blocks too,
// although the comparison it was given accepts them, and leaves the blocks
// of other runs alone.
func TestCheckRewritesEveryBlockOfARunTogether(t *testing.T) {
	const page = "<!-- run: raadmap scan -->\n```text\nreport at noon\n```\n<!-- /run -->\n" +
		"<!-- run file scan.json: raadmap scan -->\n```json\n{\"at\":\"noon\"}\n```\n<!-- /run -->\n" +
		"<!-- run: raadmap other -->\n```text\nother at noon\n```\n<!-- /run -->\n"
	path := filepath.Join(t.TempDir(), "PAGE.md")
	if err := os.WriteFile(path, []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	produce := func(example Example) (string, error) {
		switch {
		case example.File != "":
			return "{\"at\":\"one\"}\n", nil
		case example.Command == "raadmap scan":
			return "a new report at one\n", nil
		}
		return "other at one\n", nil
	}
	// The hour is a time a run measures: a block that differs in nothing
	// else is up to date.
	hourless := strings.NewReplacer("noon", "", "one", "")
	same := func(shown, fresh string) bool { return hourless.Replace(shown) == hourless.Replace(fresh) }
	if _, outdated, err := Check(path, produce, same, true); err != nil || len(outdated) != 0 {
		t.Fatalf("Check with update reported %+v, %v", outdated, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer("report at noon", "a new report at one", `{"at":"noon"}`, `{"at":"one"}`).Replace(page)
	if string(raw) != want {
		t.Errorf("the page after an update:\n%s\nwant:\n%s", raw, want)
	}
}
