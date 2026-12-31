package tsubasa

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	streamPipeBufferSize = 512 * 1024
	datagramPipeQueueLen = 256
)

type pipeHalf struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	head     int
	size     int
	writeEOF bool
	closed   bool
	readDL   time.Time
	writeDL  time.Time
	rTimer   *time.Timer
	wTimer   *time.Timer
}

func newPipeHalf(capacity int) *pipeHalf {
	h := &pipeHalf{
		buf: make([]byte, capacity),
	}
	h.cond = sync.NewCond(&h.mu)
	return h
}

func (h *pipeHalf) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	for h.size == 0 {
		if h.closed {
			return 0, net.ErrClosed
		}
		if h.writeEOF {
			return 0, io.EOF
		}
		if !h.readDL.IsZero() && !time.Now().Before(h.readDL) {
			return 0, os.ErrDeadlineExceeded
		}
		h.cond.Wait()
	}

	n := min(len(p), h.size)
	first := min(n, len(h.buf)-h.head)
	copy(p[:first], h.buf[h.head:h.head+first])
	if n > first {
		copy(p[first:n], h.buf[:n-first])
	}
	h.head = (h.head + n) % len(h.buf)
	h.size -= n
	h.cond.Broadcast()
	return n, nil
}

func (h *pipeHalf) write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	written := 0
	for written < len(p) {
		for h.size == len(h.buf) {
			if h.closed || h.writeEOF {
				return written, io.ErrClosedPipe
			}
			if !h.writeDL.IsZero() && !time.Now().Before(h.writeDL) {
				return written, os.ErrDeadlineExceeded
			}
			h.cond.Wait()
		}
		if h.closed || h.writeEOF {
			return written, io.ErrClosedPipe
		}
		avail := len(h.buf) - h.size
		n := min(len(p)-written, avail)
		tail := (h.head + h.size) % len(h.buf)
		first := min(n, len(h.buf)-tail)
		copy(h.buf[tail:tail+first], p[written:written+first])
		if n > first {
			copy(h.buf[:n-first], p[written+first:written+n])
		}
		h.size += n
		written += n
		h.cond.Broadcast()
	}
	return written, nil
}

func (h *pipeHalf) closeWrite() {
	h.mu.Lock()
	h.writeEOF = true
	h.cond.Broadcast()
	h.mu.Unlock()
}

func (h *pipeHalf) closeAll() {
	h.mu.Lock()
	h.closed = true
	h.writeEOF = true
	if h.rTimer != nil {
		h.rTimer.Stop()
		h.rTimer = nil
	}
	if h.wTimer != nil {
		h.wTimer.Stop()
		h.wTimer = nil
	}
	h.cond.Broadcast()
	h.mu.Unlock()
}

func (h *pipeHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.readDL = t
	if h.rTimer != nil {
		h.rTimer.Stop()
		h.rTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			h.cond.Broadcast()
		} else {
			h.rTimer = time.AfterFunc(d, func() {
				h.mu.Lock()
				h.cond.Broadcast()
				h.mu.Unlock()
			})
		}
	}
	h.mu.Unlock()
}

func (h *pipeHalf) setWriteDeadline(t time.Time) {
	h.mu.Lock()
	h.writeDL = t
	if h.wTimer != nil {
		h.wTimer.Stop()
		h.wTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			h.cond.Broadcast()
		} else {
			h.wTimer = time.AfterFunc(d, func() {
				h.mu.Lock()
				h.cond.Broadcast()
				h.mu.Unlock()
			})
		}
	}
	h.mu.Unlock()
}

// streamPipeConn is a buffered in-memory bidirectional net.Conn with half-close support.
type streamPipeConn struct {
	r      *pipeHalf
	w      *pipeHalf
	local  net.Addr
	remote net.Addr
}

func newStreamPipe(localAddr, remoteAddr net.Addr) (net.Conn, net.Conn) {
	a2b := newPipeHalf(streamPipeBufferSize)
	b2a := newPipeHalf(streamPipeBufferSize)
	relaySide := &streamPipeConn{
		r:      b2a,
		w:      a2b,
		local:  localAddr,
		remote: remoteAddr,
	}
	routerSide := &streamPipeConn{
		r:      a2b,
		w:      b2a,
		local:  remoteAddr,
		remote: localAddr,
	}
	return relaySide, routerSide
}

func (c *streamPipeConn) Read(p []byte) (int, error)  { return c.r.read(p) }
func (c *streamPipeConn) Write(p []byte) (int, error) { return c.w.write(p) }
func (c *streamPipeConn) CloseWrite() error {
	c.w.closeWrite()
	return nil
}

func (c *streamPipeConn) Close() error {
	c.w.closeWrite()
	c.r.closeAll()
	return nil
}

func (c *streamPipeConn) LocalAddr() net.Addr  { return c.local }
func (c *streamPipeConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamPipeConn) SetDeadline(t time.Time) error {
	c.r.setReadDeadline(t)
	c.w.setWriteDeadline(t)
	return nil
}

func (c *streamPipeConn) SetReadDeadline(t time.Time) error {
	c.r.setReadDeadline(t)
	return nil
}

func (c *streamPipeConn) SetWriteDeadline(t time.Time) error {
	c.w.setWriteDeadline(t)
	return nil
}

// datagramPipe bridges relay.Server's per-target UDP net.Conn with sing-box's N.PacketConn
// while preserving full UDP datagram boundaries.
type datagramPipe struct {
	destination M.Socksaddr
	localAddr   net.Addr
	remoteAddr  net.Addr
	toRouter    chan []byte
	toRelay     chan []byte
	closed      chan struct{}
	closeOnce   sync.Once
}

func newDatagramPipe(localAddr net.Addr, destination M.Socksaddr) (net.Conn, N.PacketConn) {
	p := &datagramPipe{
		destination: destination,
		localAddr:   localAddr,
		remoteAddr:  destination.UDPAddr(),
		toRouter:    make(chan []byte, datagramPipeQueueLen),
		toRelay:     make(chan []byte, datagramPipeQueueLen),
		closed:      make(chan struct{}),
	}
	return &datagramPipeRelayConn{pipe: p}, &datagramPipePacketConn{pipe: p}
}

func (p *datagramPipe) close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
	})
	return nil
}

type datagramPipeRelayConn struct {
	pipe   *datagramPipe
	mu     sync.Mutex
	readDL time.Time
}

func (c *datagramPipeRelayConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	dl := c.readDL
	c.mu.Unlock()

	var timerCh <-chan time.Time
	var timer *time.Timer
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}

	select {
	case pkt := <-c.pipe.toRelay:
		n := copy(b, pkt)
		return n, nil
	case <-c.pipe.closed:
		return 0, net.ErrClosed
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *datagramPipeRelayConn) Write(b []byte) (int, error) {
	select {
	case <-c.pipe.closed:
		return 0, net.ErrClosed
	default:
	}
	pkt := make([]byte, len(b))
	copy(pkt, b)
	select {
	case c.pipe.toRouter <- pkt:
		return len(b), nil
	case <-c.pipe.closed:
		return 0, net.ErrClosed
	default:
		// Drop on overflow to match UDP semantics and avoid stalling the stream reader.
		return len(b), nil
	}
}

func (c *datagramPipeRelayConn) Close() error                       { return c.pipe.close() }
func (c *datagramPipeRelayConn) LocalAddr() net.Addr                { return c.pipe.localAddr }
func (c *datagramPipeRelayConn) RemoteAddr() net.Addr               { return c.pipe.remoteAddr }
func (c *datagramPipeRelayConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *datagramPipeRelayConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *datagramPipeRelayConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.mu.Unlock()
	return nil
}

type datagramPipePacketConn struct {
	pipe   *datagramPipe
	mu     sync.Mutex
	readDL time.Time
}

func (c *datagramPipePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.mu.Lock()
	dl := c.readDL
	c.mu.Unlock()

	var timerCh <-chan time.Time
	var timer *time.Timer
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return M.Socksaddr{}, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}

	select {
	case pkt := <-c.pipe.toRouter:
		_, err := buffer.Write(pkt)
		if err != nil {
			return M.Socksaddr{}, err
		}
		return c.pipe.destination, nil
	case <-c.pipe.closed:
		return M.Socksaddr{}, net.ErrClosed
	case <-timerCh:
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *datagramPipePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-c.pipe.closed:
		return net.ErrClosed
	default:
	}
	pkt := make([]byte, buffer.Len())
	copy(pkt, buffer.Bytes())
	select {
	case c.pipe.toRelay <- pkt:
		return nil
	case <-c.pipe.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (c *datagramPipePacketConn) Close() error                       { return c.pipe.close() }
func (c *datagramPipePacketConn) LocalAddr() net.Addr                { return c.pipe.localAddr }
func (c *datagramPipePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *datagramPipePacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *datagramPipePacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.mu.Unlock()
	return nil
}
