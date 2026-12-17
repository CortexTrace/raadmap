package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/output"
)

// twoRecords are two open ports of one host, the higher port found first.
var twoRecords = []output.Record{
	{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: output.ProtocolTCP, State: output.StateOpen, Service: "http"},
	{Host: "127.0.0.1", IP: "127.0.0.1", Port: 22, Protocol: output.ProtocolTCP, State: output.StateOpen, Service: "ssh"},
}

// portsIn lists the ports of the port records in JSON lines, in order.
func portsIn(t *testing.T, lines string) []float64 {
	t.Helper()
	var ports []float64
	for _, rec := range portRecords(t, lines) {
		ports = append(ports, rec["port"].(float64))
	}
	return ports
}

func TestStreamedJSONLinesAppearAsFound(t *testing.T) {
	var stdout bytes.Buffer
	out, err := openSinks([]cli.Output{{Format: output.FormatJSONLines, Path: cli.StdoutPath}}, &stdout, sinkOptions{stream: true})
	if err != nil {
		t.Fatal(err)
	}
	out.stream(twoRecords[0])
	if got := portsIn(t, stdout.String()); len(got) != 1 || got[0] != 443 {
		t.Fatalf("after one record the output holds ports %v, want it there already", got)
	}
	out.stream(twoRecords[1])
	report := finishReport(buildReport(nil, timeZero, &cli.Plan{}), output.Stats{}, twoRecords)
	if err := out.finish(report); err != nil {
		t.Fatal(err)
	}
	if got := portsIn(t, stdout.String()); len(got) != 2 || got[0] != 443 || got[1] != 22 {
		t.Errorf("ports = %v, want each record once, in the order found", got)
	}
}

func TestUnstreamedJSONLinesAreWrittenFromTheFinishedReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	out, err := openSinks([]cli.Output{{Format: output.FormatJSONLines, Path: path}}, nil, sinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range twoRecords {
		out.stream(r)
	}
	if data, _ := os.ReadFile(path); len(data) != 0 {
		t.Fatalf("nothing should be written before the scan ends, got %q", data)
	}
	if err := out.finish(finishReport(buildReport(nil, timeZero, &cli.Plan{}), output.Stats{}, twoRecords)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := portsIn(t, string(data)); len(got) != 2 || got[0] != 22 || got[1] != 443 {
		t.Errorf("ports = %v, want both records in port order", got)
	}
}

func TestBuildReportOrdersRecordsByHostThenPort(t *testing.T) {
	stats := output.Stats{HostDetails: []output.Host{{IP: "127.0.0.2"}, {IP: "127.0.0.1"}}}
	records := []output.Record{
		{IP: "127.0.0.1", Port: 80}, {IP: "127.0.0.2", Port: 443}, {IP: "127.0.0.1", Port: 22}, {IP: "127.0.0.2", Port: 22},
	}
	report := finishReport(buildReport([]string{"-p", "22"}, timeZero, &cli.Plan{Ports: []int{22, 80, 443}}), stats, records)
	var order []string
	for _, r := range report.Records {
		order = append(order, r.IP+":"+itoa(r.Port))
	}
	want := "127.0.0.2:22 127.0.0.2:443 127.0.0.1:22 127.0.0.1:80"
	if got := strings.Join(order, " "); got != want {
		t.Errorf("order = %s, want %s: hosts in scan order, ports ascending", got, want)
	}
	if len(report.ScannedPorts) != 3 {
		t.Errorf("scanned ports = %v, want the plan's port list", report.ScannedPorts)
	}
	if strings.Join(report.Args, " ") != "raadmap -p 22" || report.Version == "" || report.Finished.Before(report.Started) {
		t.Errorf("report header = %q, %q, %v to %v", report.Args, report.Version, report.Started, report.Finished)
	}
	if records[0].Port != 80 {
		t.Error("building the report must not reorder the caller's records")
	}
}

func TestSinkErrorsAreReported(t *testing.T) {
	out, err := openSinks([]cli.Output{{Format: output.FormatJSONLines, Path: cli.StdoutPath}}, failingWriter{}, sinkOptions{stream: true})
	if err != nil {
		t.Fatal(err)
	}
	out.stream(twoRecords[0])
	if err := out.finish(output.Report{}); err == nil || !strings.Contains(err.Error(), "standard output") {
		t.Errorf("err = %v, want the failed write to standard output reported", err)
	}
	if err := out.close(); err != nil {
		t.Errorf("closing twice gave %v", err)
	}
}
