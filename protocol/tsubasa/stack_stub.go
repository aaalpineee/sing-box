//go:build !with_gvisor

package tsubasa

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type stackPacketIO struct{}

func newStackPacketIO(context.Context, logger.ContextLogger, uint32, []netip.Prefix, tun.Handler, time.Duration, tun.NATMapping, tun.NATFiltering, uint32) (*stackPacketIO, error) {
	return nil, E.New("tsubasa endpoint requires gVisor, please rebuild with -tags with_gvisor")
}

func (s *stackPacketIO) Start() error                     { return nil }
func (s *stackPacketIO) ReadPacket() ([]byte, error)      { return nil, net.ErrClosed }
func (s *stackPacketIO) WritePacket([]byte) error         { return nil }
func (s *stackPacketIO) WakeRead()                        {}
func (s *stackPacketIO) Close() error                     { return nil }
func (s *stackPacketIO) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, E.New("gVisor not included")
}
func (s *stackPacketIO) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("gVisor not included")
}
