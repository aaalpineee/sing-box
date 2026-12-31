package tsubasa

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TsubasaEndpointOptions](registry, C.TypeTsubasa, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx            context.Context
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	logger         log.ContextLogger
	dialerOptions  option.DialerOptions
	localAddresses []netip.Prefix
	builtCfg       *builtClientConfig
	useStreams     bool
	useDatagrams   bool
	stack          *stackPacketIO
	cancel         context.CancelFunc
	readyCh        chan struct{}
	closedCh       chan struct{}
	mu             sync.Mutex
	client         *relay.Client
	startErr       error
	closeOnce      sync.Once
	wg             sync.WaitGroup
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaEndpointOptions) (adapter.Endpoint, error) {
	if len(options.Address) == 0 {
		return nil, E.New("missing `address` for tsubasa endpoint")
	}
	networks := options.Network.Build()
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}
	}
	builtCfg, err := buildClientConfig(options.TsubasaClientOptions, logger, options.Address, false)
	if err != nil {
		return nil, err
	}
	useStreams := true
	if options.Streams != nil {
		useStreams = *options.Streams
	}
	useDatagrams := false
	if options.Datagrams != nil {
		useDatagrams = *options.Datagrams
	}
	udpTimeout := options.UDPTimeout.Build()
	if udpTimeout <= 0 {
		udpTimeout = C.UDPTimeout
	}

	ep := &Endpoint{
		Adapter:        endpoint.NewAdapterWithDialerOptions(C.TypeTsubasa, tag, networks, options.DialerOptions),
		ctx:            ctx,
		router:         router,
		dnsRouter:      service.FromContext[adapter.DNSRouter](ctx),
		logger:         logger,
		dialerOptions:  options.DialerOptions,
		localAddresses: options.Address,
		builtCfg:       builtCfg,
		useStreams:     useStreams,
		useDatagrams:   useDatagrams,
		readyCh:        make(chan struct{}),
		closedCh:       make(chan struct{}),
	}

	stackDev, err := newStackPacketIO(
		ctx,
		logger,
		options.TunMTU,
		options.Address,
		ep,
		udpTimeout,
		tun.NATMapping(options.UDPMapping),
		tun.NATFiltering(options.UDPFiltering),
		options.UDPNATMax,
	)
	if err != nil {
		return nil, err
	}
	ep.stack = stackDev
	return ep, nil
}

func (e *Endpoint) Start(stage adapter.StartStage) error {
	switch stage {
	case adapter.StartStateStart:
		return e.stack.Start()
	case adapter.StartStatePostStart:
		e.builtCfg.setControl(buildSocketControl(e.ctx, e.dialerOptions))
		runCtx, cancel := context.WithCancel(e.ctx)
		e.cancel = cancel
		e.wg.Add(1)
		go e.startLoop(runCtx)
	}
	return nil
}

func (e *Endpoint) startLoop(ctx context.Context) {
	defer e.wg.Done()
	for {
		addrs, err := resolveUDPAddrs(ctx, e.builtCfg.rawAddrs)
		if err != nil {
			e.mu.Lock()
			e.startErr = err
			e.mu.Unlock()
			e.logger.Warn("resolve tsubasa server failed: ", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		var client *relay.Client
		if e.builtCfg.useVia {
			client = relay.NewCarriedClientVia(e.stack, addrs, e.builtCfg.hopCfg, e.builtCfg.cfg, e.builtCfg.keepalive)
		} else {
			client = relay.NewPacketClient(e.stack, addrs, e.builtCfg.cfg, e.builtCfg.keepalive)
		}

		e.mu.Lock()
		e.client = client
		e.mu.Unlock()

		if err := client.Start(ctx); err != nil {
			e.mu.Lock()
			e.startErr = err
			e.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			e.logger.Warn("start tsubasa endpoint client failed: ", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		e.mu.Lock()
		e.startErr = nil
		e.mu.Unlock()
		close(e.readyCh)
		e.logger.Info("tsubasa endpoint connected (streams=", client.StreamsAvailable(), ", datagrams=", client.DatagramsAvailable(), ")")

		<-ctx.Done()
		client.Wait()
		return
	}
}

func (e *Endpoint) waitClient(ctx context.Context) (*relay.Client, error) {
	select {
	case <-e.readyCh:
		e.mu.Lock()
		client := e.client
		e.mu.Unlock()
		if client == nil {
			return nil, E.New("tsubasa endpoint is not initialized")
		}
		return client, nil
	case <-e.closedCh:
		return nil, net.ErrClosed
	case <-ctx.Done():
		e.mu.Lock()
		lastErr := e.startErr
		e.mu.Unlock()
		if lastErr != nil {
			return nil, E.Cause(lastErr, "tsubasa endpoint not ready")
		}
		return nil, ctx.Err()
	}
}

func (e *Endpoint) Close() error {
	e.closeOnce.Do(func() {
		close(e.closedCh)
		if e.cancel != nil {
			e.cancel()
		}
		if e.stack != nil {
			e.stack.WakeRead()
			_ = e.stack.Close()
		}
		e.wg.Wait()
	})
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, err := e.waitClient(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
		if e.useStreams && client.StreamsAvailable() {
			conn, streamErr := client.OpenStream(formatDestination(destination))
			if streamErr == nil {
				return conn, nil
			}
			if streamErr != relay.ErrNoStreams {
				return nil, streamErr
			}
		}
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		if e.useDatagrams && client.DatagramsAvailable() {
			flow, udpErr := client.OpenUDP(formatDestination(destination))
			if udpErr == nil {
				return &datagramNetConn{flow: flow, remote: normalizeUDPAddr(destination)}, nil
			}
			if udpErr != relay.ErrNoStreams {
				return nil, udpErr
			}
		}
	}

	if destination.IsDomain() {
		if e.dnsRouter == nil {
			return nil, E.New("missing DNS router to resolve ", destination.Fqdn)
		}
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.stack, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.stack.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	client, err := e.waitClient(ctx)
	if err != nil {
		return nil, err
	}
	if e.useDatagrams && client.DatagramsAvailable() {
		return newTsubasaPacketConn(client), nil
	}
	if destination.IsDomain() {
		if e.dnsRouter == nil {
			return nil, E.New("missing DNS router to resolve ", destination.Fqdn)
		}
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		conn, _, err := N.ListenSerial(ctx, e.stack, destination, destinationAddresses)
		return conn, err
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.stack.ListenPacket(ctx, destination)
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	for _, localPrefix := range e.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	metadata.Destination = destination
	for _, localPrefix := range e.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
			break
		}
	}
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(e.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	for _, localPrefix := range e.localAddresses {
		if localPrefix.Contains(destination.Addr()) {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
	}
	return adapter.JudgeFlow(e.router, e.Tag(), e.Type(), network, source, destination, firstPacket)
}
