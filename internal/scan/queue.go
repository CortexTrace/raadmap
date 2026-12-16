package scan

import (
	"net"
	"sync"
)

// workQueue is an unbounded first-in, first-out queue served by a fixed
// number of workers. A producer never waits on it, so the connect scan is
// never held up by slower work queued behind it.
type workQueue[T any] struct {
	mu    sync.Mutex
	ready *sync.Cond
	items []T
	// idle counts the workers waiting for an item.
	idle   int
	closed bool
}

// newWorkQueue returns an empty queue.
func newWorkQueue[T any]() *workQueue[T] {
	q := &workQueue[T]{}
	q.ready = sync.NewCond(&q.mu)
	return q
}

// push adds the item built by build. build is told whether a worker is free
// to take the item at once, which lets the producer decide what the item
// should hold on to while it waits.
func (q *workQueue[T]) push(build func(immediate bool) T) {
	q.mu.Lock()
	q.items = append(q.items, build(q.idle > len(q.items)))
	q.mu.Unlock()
	q.ready.Signal()
}

// pop waits for an item. It returns false once the queue is closed and
// empty.
func (q *workQueue[T]) pop() (item T, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.idle++
		q.ready.Wait()
		q.idle--
	}
	if len(q.items) == 0 {
		return item, false
	}
	item = q.items[0]
	var zero T
	q.items[0] = zero
	q.items = q.items[1:]
	return item, true
}

// close lets the workers finish what is queued and then stop.
func (q *workQueue[T]) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.ready.Broadcast()
}

// serve starts workers goroutines that call handle for each item, and
// returns a function that waits for them to stop after close.
func (q *workQueue[T]) serve(workers int, handle func(T)) (wait func()) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				item, ok := q.pop()
				if !ok {
					return
				}
				handle(item)
			}
		})
	}
	return wg.Wait
}

// parkedConns holds connections that the connect scan found open, keyed by
// address, until the first service probe of the same port claims them.
type parkedConns struct {
	mu    sync.Mutex
	conns map[string]net.Conn
}

// put parks conn for address.
func (p *parkedConns) put(address string, conn net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		p.conns = make(map[string]net.Conn)
	}
	p.conns[address] = conn
}

// take hands over the connection parked for address, or nil.
func (p *parkedConns) take(address string) net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	conn := p.conns[address]
	delete(p.conns, address)
	return conn
}

// drop closes the connection parked for address if nothing claimed it.
func (p *parkedConns) drop(address string) {
	if conn := p.take(address); conn != nil {
		_ = conn.Close()
	}
}
