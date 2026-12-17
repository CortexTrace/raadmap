package output

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// coveredTypes are the types whose every field the full report must set
// somewhere, so the golden files show how each field is rendered.
var coveredTypes = []reflect.Type{
	reflect.TypeFor[Report](),
	reflect.TypeFor[Caveat](),
	reflect.TypeFor[Stats](),
	reflect.TypeFor[Host](),
	reflect.TypeFor[Route](),
	reflect.TypeFor[Hop](),
	reflect.TypeFor[Neighbour](),
	reflect.TypeFor[DeviceName](),
	reflect.TypeFor[Record](),
	reflect.TypeFor[Via](),
	reflect.TypeFor[Evidence](),
	reflect.TypeFor[SSHInfo](),
	reflect.TypeFor[HTTPInfo](),
	reflect.TypeFor[Vulnerability](),
	reflect.TypeFor[RuledOut](),
	reflect.TypeFor[tlsinfo.Info](),
	reflect.TypeFor[tlsinfo.Certificate](),
}

// setFields walks a value and records, as "Type.Field", every struct field
// that holds something other than its zero value anywhere in it.
func setFields(v reflect.Value, seen map[string]bool) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			setFields(v.Elem(), seen)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			setFields(v.Index(i), seen)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			field := v.Field(i)
			if !field.IsZero() {
				seen[v.Type().Name()+"."+v.Type().Field(i).Name] = true
			}
			setFields(field, seen)
		}
	}
}

func TestFixtureExercisesEveryField(t *testing.T) {
	seen := map[string]bool{}
	setFields(reflect.ValueOf(fullReport()), seen)
	setFields(reflect.ValueOf(udpReport()), seen)
	setFields(reflect.ValueOf(packetReport()), seen)
	setFields(reflect.ValueOf(finAckReport()), seen)
	var missing []string
	for _, typ := range coveredTypes {
		for i := range typ.NumField() {
			if name := typ.Name() + "." + typ.Field(i).Name; !seen[name] {
				missing = append(missing, name)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the fixtures leave these fields at their zero value everywhere, so no golden file shows them: %s",
			strings.Join(missing, ", "))
	}
}

// TestFixtureCoversEveryStateAndReason holds the full report to listing a port
// in every state and for every reason the scanner can give.
func TestFixtureCoversEveryStateAndReason(t *testing.T) {
	states, reasons := map[string]bool{}, map[string]bool{}
	for _, rec := range append(fullReport().Records, udpReport().Records...) {
		states[rec.State] = true
		reasons[rec.Reason] = true
	}
	for _, state := range []string{StateOpen, StateClosed, StateFiltered, StateOpenFiltered} {
		if !states[state] {
			t.Errorf("no record in state %q", state)
		}
	}
	for _, reason := range []string{ReasonConnected, ReasonRefused, ReasonNoAnswer, ReasonUnreachable, ReasonUDPResponse, ReasonPortUnreachable} {
		if !reasons[reason] {
			t.Errorf("no record with reason %q", reason)
		}
	}
}

// TestFixtureCountsAgree checks the full report against itself: the totals
// are the sum of the hosts, and each host's ports add up to the ports scanned.
func TestFixtureCountsAgree(t *testing.T) {
	for name, build := range goldenReports {
		r := build()
		var open, closed, filtered int
		for _, h := range r.Stats.HostDetails {
			open, closed, filtered = open+h.Open, closed+h.Closed, filtered+h.Filtered
			if got := h.countsOf(ProtocolTCP).total(); got != r.Stats.Ports {
				t.Errorf("%s: host %s counts %d ports, the scan %d", name, h.IP, got, r.Stats.Ports)
			}
		}
		if open != r.Stats.Open || closed != r.Stats.Closed || filtered != r.Stats.Filtered {
			t.Errorf("%s: hosts sum to %d/%d/%d, Stats say %d/%d/%d", name, open, closed, filtered,
				r.Stats.Open, r.Stats.Closed, r.Stats.Filtered)
		}
		var udp PortCounts
		for _, h := range r.Stats.HostDetails {
			if h.UDP == nil {
				continue
			}
			udp = PortCounts{Open: udp.Open + h.UDP.Open, Closed: udp.Closed + h.UDP.Closed,
				Filtered: udp.Filtered + h.UDP.Filtered, OpenFiltered: udp.OpenFiltered + h.UDP.OpenFiltered}
			if h.UDP.total() != r.Stats.UDPPorts {
				t.Errorf("%s: host %s counts %d UDP ports, the scan %d", name, h.IP, h.UDP.total(), r.Stats.UDPPorts)
			}
		}
		if udp != r.Stats.UDP || len(r.ScannedUDPPorts) != r.Stats.UDPPorts {
			t.Errorf("%s: hosts sum to UDP %+v, Stats say %+v of %d ports", name, udp, r.Stats.UDP, r.Stats.UDPPorts)
		}
		for _, lane := range []struct {
			protocol string
			each     int
			total    PortCounts
			scanned  []int
		}{{ProtocolSCTP, r.Stats.SCTPPorts, r.Stats.SCTP, r.ScannedSCTPPorts}, {ProtocolIP, r.Stats.Protocols, r.Stats.ProtocolCounts, r.ScannedProtocols}} {
			var sum PortCounts
			for _, h := range r.Stats.HostDetails {
				c := h.countsOf(lane.protocol)
				sum.Add(c)
				if c.total() != lane.each {
					t.Errorf("%s: host %s counts %d %s ports, the scan %d", name, h.IP, c.total(), lane.protocol, lane.each)
				}
			}
			if sum != lane.total || len(lane.scanned) != lane.each {
				t.Errorf("%s: hosts sum to %s %+v, Stats say %+v of %d", name, lane.protocol, sum, lane.total, lane.each)
			}
		}
		if len(r.ScannedPorts) != r.Stats.Ports || len(r.Stats.HostDetails) != r.Stats.Hosts {
			t.Errorf("%s: the port list or the host list disagrees with Stats", name)
		}
	}
}
