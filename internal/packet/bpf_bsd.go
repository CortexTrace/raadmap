//go:build darwin || dragonfly || freebsd || netbsd || openbsd

// The device is set up with the syscall package's BPF calls, which Go froze
// in version 1.7. The replacement their notice names, golang.org/x/net/bpf,
// writes filter programs and opens no device, and golang.org/x/sys offers
// no call that names an interface or sets a read timeout on every one of
// these systems, so the frozen calls are still the ones to use.
//lint:file-ignore SA1019 the frozen BPF calls have no replacement that sets up a device on every BSD

package packet

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// The device of the Berkeley Packet Filter (bpf(4)). Newer systems have one
// device that may be opened many times; older ones, and macOS, number them
// and each may be opened once.
const (
	bpfCloning  = "/dev/bpf"
	bpfNumbered = "/dev/bpf%d"
	// bpfDevices is how many numbered devices are tried before giving up.
	bpfDevices = 256
)

// captureWait is the longest one read of the device blocks. The device is
// set to return as soon as a frame arrives, so this only bounds how long a
// capture takes to notice that it has been closed.
const captureWait = 100 * time.Millisecond

// systemLayout is where this system puts the fields of the header before
// each captured frame.
var systemLayout = bpfLayout{
	offCaplen: int(unsafe.Offsetof(syscall.BpfHdr{}.Caplen)),
	offHdrlen: int(unsafe.Offsetof(syscall.BpfHdr{}.Hdrlen)),
	fixedLen:  int(unsafe.Offsetof(syscall.BpfHdr{}.Hdrlen) + unsafe.Sizeof(syscall.BpfHdr{}.Hdrlen)),
	alignment: syscall.BPF_ALIGNMENT,
}

// openBPF opens a free device for reading. A device that is busy is
// passed over; one this program may not open gives ErrPermission.
func openBPF() (int, error) {
	fd, err := syscall.Open(bpfCloning, syscall.O_RDONLY, 0)
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, os.ErrPermission) {
		return noSocket, fmt.Errorf("%w (%s: %v)", ErrPermission, bpfCloning, err)
	}
	for n := range bpfDevices {
		name := fmt.Sprintf(bpfNumbered, n)
		fd, err = syscall.Open(name, syscall.O_RDONLY, 0)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, os.ErrPermission):
			return noSocket, fmt.Errorf("%w (%s: %v)", ErrPermission, name, err)
		case !errors.Is(err, syscall.EBUSY):
			// The numbered devices have run out, or the system has none.
			return noSocket, fmt.Errorf("packet: no free packet filter device: %w", err)
		}
	}
	return noSocket, fmt.Errorf("packet: all %d packet filter devices are busy", bpfDevices)
}

// capture reads the frames of one interface.
type capture struct {
	fd      int
	link    LinkType
	buf     []byte
	stopped atomic.Bool
	done    sync.WaitGroup
}

// startCapture attaches a device to an interface and starts passing what
// it reads to deliver. It returns once the device is capturing, so a probe
// sent afterwards cannot be answered unseen.
func startCapture(iface string, deliver func(Reply)) (*capture, error) {
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	c, err := configure(fd, iface)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("packet: reading replies on %s: %w", iface, err)
	}
	c.done.Go(func() { c.run(deliver) })
	return c, nil
}

// configure prepares an open device: the interface it reads, the size of
// its buffer, and reads that return as soon as a frame arrives or after
// captureWait with none.
func configure(fd int, iface string) (*capture, error) {
	size, err := syscall.BpfBuflen(fd)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		return nil, err
	}
	if err := syscall.SetBpfImmediate(fd, 1); err != nil {
		return nil, err
	}
	wait := syscall.NsecToTimeval(int64(captureWait))
	if err := syscall.SetBpfTimeout(fd, &wait); err != nil {
		return nil, err
	}
	link, err := syscall.BpfDatalink(fd)
	if err != nil {
		return nil, err
	}
	if !LinkType(link).Supported() {
		return nil, fmt.Errorf("its link type (%d) is not one RaadMap reads", link)
	}
	return &capture{fd: fd, link: LinkType(link), buf: make([]byte, size)}, nil
}

// run reads the device until the capture is stopped. A read must offer the
// whole of the device's buffer (bpf(4)).
func (c *capture) run(deliver func(Reply)) {
	for !c.stopped.Load() {
		n, err := syscall.Read(c.fd, c.buf)
		if err != nil && !errors.Is(err, syscall.EINTR) && !errors.Is(err, syscall.EAGAIN) {
			return
		}
		if n > 0 {
			decodeCapture(c.buf[:n], systemLayout, c.link, time.Now(), deliver)
		}
	}
}

// stop ends the reading and closes the device.
func (c *capture) stop() {
	c.stopped.Store(true)
	c.done.Wait()
	_ = syscall.Close(c.fd)
}
