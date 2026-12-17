package scan

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// observedAnswer returns the first answer to probeID that an observation
// in db/observations holds, as the bytes the service sent.
func observedAnswer(t *testing.T, file, probeID string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "observations", file))
	if err != nil {
		t.Fatal(err)
	}
	var obs struct {
		Answers []struct {
			Probe string `yaml:"probe"`
			Data  string `yaml:"data"`
		} `yaml:"answers"`
	}
	if err := yaml.Unmarshal(raw, &obs); err != nil {
		t.Fatal(err)
	}
	for _, a := range obs.Answers {
		if a.Probe == probeID {
			data, err := output.Unquote(a.Data)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
	}
	t.Fatalf("%s holds no %s answer", file, probeID)
	return nil
}

// netbiosReplay serves the answer Samba gave to the netbios-session probe
// (db/observations/samba-alpine-3.20-139.yaml): it grants the session,
// then answers NEGOTIATE and SESSION_SETUP with Samba's own replies,
// taken apart with probe.SplitNetBIOSSession. It counts the connections
// on which it read anything at all.
type netbiosReplay struct {
	mu       sync.Mutex
	spoken   int
	messages int
}

// serve answers one connection.
func (r *netbiosReplay) serve(answer []byte) func(net.Conn) {
	negotiate, challenge, _ := probe.SplitNetBIOSSession(answer)
	replies := [][]byte{answer[:4], negotiate, challenge}
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(testProbeTimeout))
		for i := 0; ; i++ {
			header := make([]byte, 4)
			if _, err := io.ReadFull(c, header); err != nil {
				return
			}
			body := make([]byte, int(header[1])<<16|int(header[2])<<8|int(header[3]))
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			r.mu.Lock()
			if i == 0 {
				r.spoken++
			}
			r.messages++
			r.mu.Unlock()
			if i < len(replies) {
				_, _ = c.Write(replies[i])
			}
		}
	}
}

// TestPort139IsNamedLikePort445 identifies a port 139 that answers as the
// observed Samba file server did. The record must name Samba with the
// dialect, the signing and the names its NTLM challenge states, as port
// 445 is named, and all of it must come from the one NetBIOS session: the
// detail stage sends nothing more.
func TestPort139IsNamedLikePort445(t *testing.T) {
	replay := &netbiosReplay{}
	port := listen(t, replay.serve(observedAnswer(t, "samba-alpine-3.20-139.yaml", probe.IDNetBIOSSession)))
	target := ProbeTarget("127.0.0.1", port, "")
	target.Port = 139
	rec := record(identifyLocal(t, target))
	want := "dialect 3.1.1; message signing not required; computer RAADMAPOBS; domain RAADMAPOBS; NTLM version 6.1.0"
	if rec.Service != "netbios-ssn" || rec.Product != "Samba" || rec.Info != want {
		t.Errorf("record = %s %q info %q, want netbios-ssn Samba info %q", rec.Service, rec.Product, rec.Info, want)
	}
	replay.mu.Lock()
	defer replay.mu.Unlock()
	if replay.spoken != 1 || replay.messages != 3 {
		t.Errorf("server read %d messages on %d connections, want 3 on one", replay.messages, replay.spoken)
	}
}
