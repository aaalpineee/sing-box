package tsubasa

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	M "github.com/sagernet/sing/common/metadata"
)

type receivedDatagram struct {
	data []byte
	from net.Addr
}

// tsubasaPacketConn adapts tsubasa's per-destination OpenUDP DatagramFlow to a
// standard net.PacketConn.
type tsubasaPacketConn struct {
	client *relay.Client

	mu           sync.Mutex
	flows        map[string]relay.DatagramFlow
	readDeadline time.Time
	deadlineCh   chan struct{}
	closed       bool
	closeCh      chan struct{}

	readCh chan receivedDatagram
	wg     sync.WaitGroup
}

func newTsubasaPacketConn(client *relay.Client) *tsubasaPacketConn {
	return &tsubasaPacketConn{
		client:     client,
		flows:      make(map[string]relay.DatagramFlow),
		deadlineCh: make(chan struct{}),
		closeCh:    make(chan struct{}),
		readCh:     make(chan receivedDatagram, 128),
	}
}

func (c *tsubasaPacketConn) getOrOpenFlow(addr net.Addr) (relay.DatagramFlow, error) {
	key := addrToTargetString(addr)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if flow, ok := c.flows[key]; ok {
		c.mu.Unlock()
		return flow, nil
	}
	c.mu.Unlock()

	flow, err := c.client.OpenUDP(key)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = flow.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.flows[key]; ok {
		c.mu.Unlock()
		_ = flow.Close()
		return existing, nil
	}
	c.flows[key] = flow
	c.wg.Add(1)
	c.mu.Unlock()

	go c.readFlowLoop(key, flow, normalizeUDPAddr(addr))
	return flow, nil
}

func (c *tsubasaPacketConn) readFlowLoop(key string, flow relay.DatagramFlow, remoteAddr net.Addr) {
	defer c.wg.Done()
	defer func() {
		c.mu.Lock()
		if cur, ok := c.flows[key]; ok && cur == flow {
			delete(c.flows, key)
		}
		c.mu.Unlock()
		_ = flow.Close()
	}()
	for {
		pkt, err := flow.ReadDatagram()
		if err != nil {
			return
		}
		buf := make([]byte, len(pkt))
		copy(buf, pkt)
		select {
		case c.readCh <- receivedDatagram{data: buf, from: remoteAddr}:
		case <-c.closeCh:
			return
		}
	}
}

func (c *tsubasaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		deadline := c.readDeadline
		deadlineCh := c.deadlineCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case item := <-c.readCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, item.data)
			return n, item.from, nil
		case <-c.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *tsubasaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	flow, err := c.getOrOpenFlow(addr)
	if err != nil {
		return 0, err
	}
	err = flow.SendDatagram(p)
	if err != nil {
		if errors.Is(err, relay.ErrDatagramTooLarge) {
			return len(p), nil
		}
		c.mu.Lock()
		key := addrToTargetString(addr)
		if cur, ok := c.flows[key]; ok && cur == flow {
			delete(c.flows, key)
		}
		c.mu.Unlock()
		_ = flow.Close()
		return 0, err
	}
	return len(p), nil
}

func (c *tsubasaPacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	flows := make([]relay.DatagramFlow, 0, len(c.flows))
	for k, f := range c.flows {
		flows = append(flows, f)
		delete(c.flows, k)
	}
	c.mu.Unlock()

	for _, f := range flows {
		_ = f.Close()
	}
	c.wg.Wait()
	return nil
}

func (c *tsubasaPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *tsubasaPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *tsubasaPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *tsubasaPacketConn) SetWriteDeadline(time.Time) error {
	return nil
}

// datagramNetConn wraps a single relay.DatagramFlow as a connected net.Conn.
type datagramNetConn struct {
	flow   relay.DatagramFlow
	remote net.Addr
}

func (c *datagramNetConn) Read(b []byte) (int, error) {
	pkt, err := c.flow.ReadDatagram()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, err
	}
	return copy(b, pkt), nil
}

func (c *datagramNetConn) Write(b []byte) (int, error) {
	err := c.flow.SendDatagram(b)
	if err != nil {
		if errors.Is(err, relay.ErrDatagramTooLarge) {
			return len(b), nil
		}
		return 0, err
	}
	return len(b), nil
}

func (c *datagramNetConn) Close() error {
	return c.flow.Close()
}

func (c *datagramNetConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *datagramNetConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *datagramNetConn) SetDeadline(t time.Time) error {
	return c.flow.SetReadDeadline(t)
}

func (c *datagramNetConn) SetReadDeadline(t time.Time) error {
	return c.flow.SetReadDeadline(t)
}

func (c *datagramNetConn) SetWriteDeadline(time.Time) error {
	return nil
}

func addrToTargetString(addr net.Addr) string {
	switch a := addr.(type) {
	case M.Socksaddr:
		return a.String()
	case *M.Socksaddr:
		if a != nil {
			return a.String()
		}
	case *net.UDPAddr:
		if a != nil {
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port)).String()
			}
		}
	}
	return addr.String()
}

func normalizeUDPAddr(addr net.Addr) net.Addr {
	switch a := addr.(type) {
	case M.Socksaddr:
		if a.IsIP() {
			return a.UDPAddr()
		}
		return a
	case *M.Socksaddr:
		if a != nil && a.IsIP() {
			return a.UDPAddr()
		}
		return a
	default:
		return addr
	}
}
