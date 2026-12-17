package discover

import (
	"context"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
)

// This file runs one pass of a sweep: at most one datagram or one
// connection attempt to each address that has not answered yet.

// probe is one thing a pass sends to a device: the way of finding it that
// an answer proves, and the sending itself.
type probe struct {
	method string
	send   func(ctx context.Context) (latency time.Duration, answered bool)
}

// probeFor chooses what a pass sends to a device, or reports that it sends
// nothing. A pass of connection attempts tries every device. Any other
// pass sends only to a device on an attached network: an echo request
// where the caller asks for it and the system allows it, or else an empty
// datagram where the caller asks for that and the run does not exclude its
// port.
func (e *Engine) probeFor(req Request, d *device, pass int) (probe, bool) {
	addr := d.target.Addr
	switch {
	case req.Connect != nil && pass%connectionPassEvery == 0:
		return probe{method: output.MethodConnection, send: func(ctx context.Context) (time.Duration, bool) {
			return req.Connect(ctx, addr, pass)
		}}, true
	case !d.attached:
		return probe{}, false
	case req.Echo && e.echo.usable(addr):
		return probe{method: output.MethodEcho, send: func(ctx context.Context) (time.Duration, bool) {
			return e.echo.ping(ctx, addr, req.Wait)
		}}, true
	case req.Datagram && !e.cfg.Excluded.Has(ports.UDP, int(e.knockPort)):
		return probe{method: output.MethodDatagram, send: func(ctx context.Context) (time.Duration, bool) {
			return e.knock(ctx, addr, e.knockPort, req.Wait)
		}}, true
	}
	return probe{}, false
}

// pass sends each pending device what probeFor chooses, at the caller's
// pace and with at most Request.InFlight answers awaited at once, and
// returns when every answer has arrived or its wait has run out. It
// reports whether it sent anything. Each device is written to by its own
// sending alone, and read again only once all have finished.
func (e *Engine) pass(ctx context.Context, req Request, pass int, pending []*device) (sent bool) {
	slots := make(chan struct{}, req.InFlight)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, d := range pending {
		p, sends := e.probeFor(req, d, pass)
		if !sends {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return sent
		}
		if req.Pace != nil && req.Pace(ctx) != nil {
			<-slots
			return sent
		}
		sent = true
		wg.Go(func() {
			defer func() { <-slots }()
			if latency, answered := p.send(ctx); answered {
				d.answer(p.method, latency)
			}
		})
	}
	return sent
}
