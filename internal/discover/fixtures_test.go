package discover

import (
	"bufio"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The files in testdata are our own observations, recorded with RaadMap's
// own code. No address in them belongs to a real device.
//
//   - darwin-arp.hex is the IPv4 neighbour table of a Mac (macOS 15, arm64)
//     as the routing information base returned it, one routing message a
//     line. Every IPv4 address was replaced by one reserved for
//     documentation (RFC 5737) and every hardware address by one from the
//     block reserved for it (RFC 7042), keeping only whether the address
//     was set locally. Its first line gives the moment of the recording,
//     which the expiry of each entry is read against.
//   - darwin-ndp.hex is the IPv6 neighbour table of the same Mac, treated
//     the same way: the interface identifier of every address was replaced,
//     and the prefix of every address that is not link-local.
//   - linux-neighbours.hex is the answer of a Linux kernel (arm64) to a
//     request for its neighbour table over netlink, recorded in a container
//     that had only its loopback interface and had sent two datagrams to
//     itself three seconds earlier. It holds the two entries the kernel
//     keeps for the loopback addresses and the message that ends the
//     answer.
//   - proc-net-arp.txt is /proc/net/arp. Its heading line is recorded from
//     the same container; its entries are written in the layout proc(5)
//     documents, with documentation addresses, because a container with no
//     network has none.

// capturedMark begins the line of a recording that says when it was made.
const capturedMark = "# captured "

// recording is a recorded answer of an operating system.
type recording struct {
	// data is the bytes as the system returned them.
	data []byte
	// captured is when the recording was made; zero when the file does not
	// say.
	captured time.Time
}

// loadRecording reads a recording stored as lines of hexadecimal.
func loadRecording(t *testing.T, name string) recording {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rec recording
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if seconds, isMark := strings.CutPrefix(line, capturedMark); isMark {
			unix, err := strconv.ParseInt(seconds, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			rec.captured = time.Unix(unix, 0)
			continue
		}
		part, err := hex.DecodeString(line)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rec.data = append(rec.data, part...)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return rec
}

// entryFor returns the entry for an address, failing the test when the
// table has none.
func entryFor(t *testing.T, entries []Entry, address string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Addr.String() == address {
			return e
		}
	}
	t.Fatalf("no entry for %s in %d entries", address, len(entries))
	return Entry{}
}

// testInterface names interfaces for recordings, whose indexes mean nothing
// on the machine that runs the tests.
func testInterface(index int) string {
	return "if" + strconv.Itoa(index)
}
