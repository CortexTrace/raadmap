package scan

import (
	"github.com/cortextrace/raadmap/internal/honeypot"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// honeypotPort gathers what the honeypot assessment reads of one open
// port: what the record names, the greeting the service sent unasked, the
// honeypot signatures its answers matched and what the SSH checks found.
// res is nil when nothing was asked of the port.
func honeypotPort(rec output.Record, res *Identification) honeypot.Port {
	p := honeypot.Port{
		Number:  rec.Port,
		UDP:     rec.Protocol == output.ProtocolUDP,
		Service: rec.Service,
		Product: rec.Product,
		Version: rec.Version,
		OS:      rec.OS,
	}
	if !p.UDP {
		if reg, ok := probe.Registered(rec.Port); ok {
			p.Registered = reg.Name
		}
	}
	if res == nil {
		return p
	}
	for _, r := range res.Responses {
		if r.Probe == probe.IDGreeting && !r.TLS && len(r.Data) > 0 {
			p.Greeting = r.Data
			break
		}
	}
	p.Signatures = res.Signatures
	p.SSHContradictions = len(res.SSHContradictions)
	p.SSHNoKeyExchange = res.SSHNoKeyExchange
	return p
}

// addHoneypotPort keeps what the honeypot assessment reads of one of the
// host's open ports.
func (h *hostState) addHoneypotPort(p honeypot.Port) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.honeypotPorts = append(h.honeypotPorts, p)
}

// honeypotAssessment weighs the host's signs of being a honeypot; it is
// called with h.mu held.
func (h *hostState) honeypotAssessment() *output.Honeypot {
	return honeypot.Assess(honeypot.Host{
		Ports:     h.honeypotPorts,
		Scanned:   h.open + h.closed + h.filtered,
		Open:      h.open,
		Latencies: h.samples,
	})
}
