//go:build with_gvisor

package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type stackOptions struct {
	Context         context.Context
	Logger          logger.ContextLogger
	MTU             uint32
	Address         []netip.Prefix
	Handler         tun.Handler
	UDPTimeout      time.Duration
	UDPMapping      tun.NATMapping
	UDPFiltering    tun.NATFiltering
	UDPNATMax       uint32
	InterfaceFinder any
}

type stackPacketIO struct {
	stack         *stack.Stack
	mtu           uint32
	outbound      chan *stack.PacketBuffer
	wake          chan struct{}
	done          chan struct{}
	closeOnce     sync.Once
	dispatcher    stack.NetworkDispatcher
	inet4Address  netip.Addr
	inet6Address  netip.Addr
	readBuf       []byte
	icmpForwarder *tun.ICMPForwarder
	udpForwarder  *tun.UDPForwarder
}

var (
	_ relay.PacketIO     = (*stackPacketIO)(nil)
	_ relay.ReadWaker    = (*stackPacketIO)(nil)
	_ stack.LinkEndpoint = (*tsubasaLinkEndpoint)(nil)
)

func newStackPacketIO(ctx context.Context, l logger.ContextLogger, mtu uint32, addresses []netip.Prefix, handler tun.Handler, udpTimeout time.Duration, udpMapping tun.NATMapping, udpFiltering tun.NATFiltering, udpNATMax uint32) (*stackPacketIO, error) {
	if mtu == 0 {
		mtu = 1380
	}
	dev := &stackPacketIO{
		mtu:      mtu,
		outbound: make(chan *stack.PacketBuffer, 256),
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		readBuf:  make([]byte, 65535),
	}
	ipStack, err := tun.NewGVisorStackWithOptions((*tsubasaLinkEndpoint)(dev), stack.NICOptions{}, true)
	if err != nil {
		return nil, err
	}
	for _, prefix := range addresses {
		addr := tun.AddressFromAddr(prefix.Addr())
		protoAddr := tcpip.ProtocolAddress{
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   addr,
				PrefixLen: prefix.Bits(),
			},
		}
		if prefix.Addr().Is4() {
			dev.inet4Address = prefix.Addr()
			protoAddr.Protocol = ipv4.ProtocolNumber
		} else {
			dev.inet6Address = prefix.Addr()
			protoAddr.Protocol = ipv6.ProtocolNumber
		}
		gErr := ipStack.AddProtocolAddress(tun.DefaultNIC, protoAddr, stack.AddressProperties{})
		if gErr != nil {
			ipStack.Close()
			return nil, E.New("parse local address ", protoAddr.AddressWithPrefix, ": ", gErr.String())
		}
	}
	dev.stack = ipStack
	if handler != nil {
		ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tun.NewTCPForwarder(ctx, ipStack, handler).HandlePacket)
		udpForwarder := tun.NewUDPForwarder(ctx, ipStack, handler, tun.UDPNatOptions{
			Timeout:   udpTimeout,
			Shared:    true,
			Mapping:   udpMapping,
			Filtering: udpFiltering,
			MaxSize:   udpNATMax,
		})
		ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
		dev.udpForwarder = udpForwarder
		icmpForwarder := tun.NewICMPForwarder(ipStack, handler, l)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber6, icmpForwarder.HandlePacket)
		dev.icmpForwarder = icmpForwarder
	}
	return dev, nil
}

func (s *stackPacketIO) Start() error {
	if s.udpForwarder != nil {
		return s.udpForwarder.Start()
	}
	return nil
}

func (s *stackPacketIO) ReadPacket() ([]byte, error) {
	select {
	case pkt, ok := <-s.outbound:
		if !ok {
			return nil, os.ErrClosed
		}
		defer pkt.DecRef()
		var n int
		for _, view := range pkt.AsSlices() {
			n += copy(s.readBuf[n:], view)
		}
		return s.readBuf[:n], nil
	case <-s.wake:
		return nil, relay.ErrNoPacket
	case <-s.done:
		return nil, os.ErrClosed
	}
}

func (s *stackPacketIO) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	if s.dispatcher == nil {
		return nil
	}
	var networkProtocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(pkt) {
	case header.IPv4Version:
		networkProtocol = header.IPv4ProtocolNumber
	case header.IPv6Version:
		networkProtocol = header.IPv6ProtocolNumber
	default:
		return nil
	}
	packetBuffer := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	s.dispatcher.DeliverNetworkPacket(networkProtocol, packetBuffer)
	packetBuffer.DecRef()
	return nil
}

func (s *stackPacketIO) WakeRead() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *stackPacketIO) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.icmpForwarder != nil {
			s.icmpForwarder.Close()
		}
		if s.udpForwarder != nil {
			_ = s.udpForwarder.Close()
		}
		if s.stack != nil {
			s.stack.Close()
			for _, ep := range s.stack.CleanupEndpoints() {
				ep.Abort()
			}
			s.stack.Wait()
		}
	})
	return nil
}

func (s *stackPacketIO) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	addr := tcpip.FullAddress{
		NIC:  tun.DefaultNIC,
		Port: destination.Port,
		Addr: tun.AddressFromAddr(destination.Addr),
	}
	bind := tcpip.FullAddress{
		NIC: tun.DefaultNIC,
	}
	var networkProtocol tcpip.NetworkProtocolNumber
	if destination.IsIPv4() {
		if !s.inet4Address.IsValid() {
			return nil, E.New("missing IPv4 local address")
		}
		networkProtocol = header.IPv4ProtocolNumber
		bind.Addr = tun.AddressFromAddr(s.inet4Address)
	} else {
		if !s.inet6Address.IsValid() {
			return nil, E.New("missing IPv6 local address")
		}
		networkProtocol = header.IPv6ProtocolNumber
		bind.Addr = tun.AddressFromAddr(s.inet6Address)
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return dialTCPWithBind(ctx, s.stack, bind, addr, networkProtocol)
	case N.NetworkUDP:
		return gonet.DialUDP(s.stack, &bind, &addr, networkProtocol)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (s *stackPacketIO) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	bind := tcpip.FullAddress{
		NIC: tun.DefaultNIC,
	}
	var networkProtocol tcpip.NetworkProtocolNumber
	if destination.IsIPv4() {
		if !s.inet4Address.IsValid() {
			return nil, E.New("missing IPv4 local address")
		}
		networkProtocol = header.IPv4ProtocolNumber
		bind.Addr = tun.AddressFromAddr(s.inet4Address)
	} else {
		if !s.inet6Address.IsValid() {
			return nil, E.New("missing IPv6 local address")
		}
		networkProtocol = header.IPv6ProtocolNumber
		bind.Addr = tun.AddressFromAddr(s.inet6Address)
	}
	return gonet.DialUDP(s.stack, &bind, nil, networkProtocol)
}

func dialTCPWithBind(ctx context.Context, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress, network tcpip.NetworkProtocolNumber) (*gonet.TCPConn, error) {
	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if err != nil {
		return nil, errors.New(err.String())
	}

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)

	select {
	case <-ctx.Done():
		ep.Close()
		return nil, ctx.Err()
	default:
	}

	if localAddr != (tcpip.FullAddress{}) {
		if err = ep.Bind(localAddr); err != nil {
			ep.Close()
			return nil, fmt.Errorf("ep.Bind(%+v) = %s", localAddr, err)
		}
	}

	err = ep.Connect(remoteAddr)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		return nil, &net.OpError{
			Op:   "connect",
			Net:  "tcp",
			Addr: M.SocksaddrFromNetIP(netip.AddrPortFrom(tun.AddrFromAddress(remoteAddr.Addr), remoteAddr.Port)).TCPAddr(),
			Err:  errors.New(err.String()),
		}
	}

	ep.SocketOptions().SetKeepAlive(true)
	keepAliveIdle := tcpip.KeepaliveIdleOption(15 * time.Second)
	ep.SetSockOpt(&keepAliveIdle)
	keepAliveInterval := tcpip.KeepaliveIntervalOption(15 * time.Second)
	ep.SetSockOpt(&keepAliveInterval)

	return gonet.NewTCPConn(&wq, ep), nil
}

type tsubasaLinkEndpoint stackPacketIO

func (ep *tsubasaLinkEndpoint) MTU() uint32                                 { return ep.mtu }
func (ep *tsubasaLinkEndpoint) SetMTU(uint32)                               {}
func (ep *tsubasaLinkEndpoint) MaxHeaderLength() uint16                     { return 0 }
func (ep *tsubasaLinkEndpoint) LinkAddress() tcpip.LinkAddress              { return "" }
func (ep *tsubasaLinkEndpoint) SetLinkAddress(tcpip.LinkAddress)            {}
func (ep *tsubasaLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityRXChecksumOffload }
func (ep *tsubasaLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher)   { ep.dispatcher = dispatcher }
func (ep *tsubasaLinkEndpoint) IsAttached() bool                            { return ep.dispatcher != nil }
func (ep *tsubasaLinkEndpoint) Wait()                                       {}
func (ep *tsubasaLinkEndpoint) ARPHardwareType() header.ARPHardwareType     { return header.ARPHardwareNone }
func (ep *tsubasaLinkEndpoint) AddHeader(*stack.PacketBuffer)               {}
func (ep *tsubasaLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool        { return true }
func (ep *tsubasaLinkEndpoint) Close()                                      {}
func (ep *tsubasaLinkEndpoint) SetOnCloseAction(func())                     {}

func (ep *tsubasaLinkEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, packetBuffer := range list.AsSlice() {
		packetBuffer.IncRef()
		select {
		case <-ep.done:
			packetBuffer.DecRef()
			return 0, &tcpip.ErrClosedForSend{}
		case ep.outbound <- packetBuffer:
		}
	}
	return list.Len(), nil
}
