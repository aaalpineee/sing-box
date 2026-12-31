package tsubasa

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.TsubasaOutboundOptions](registry, C.TypeTsubasa, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	ctx           context.Context
	logger        log.ContextLogger
	dialerOptions option.DialerOptions
	builtCfg      *builtClientConfig
	app       *nullPacketIO
	cancel    context.CancelFunc
	readyCh   chan struct{}
	closedCh  chan struct{}
	mu        sync.Mutex
	client    *relay.Client
	startErr  error
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaOutboundOptions) (adapter.Outbound, error) {
	networks := options.Network.Build()
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}
	builtCfg, err := buildClientConfig(options.TsubasaClientOptions, logger, nil, true)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:       outbound.NewAdapterWithDialerOptions(C.TypeTsubasa, tag, networks, options.DialerOptions),
		ctx:           ctx,
		logger:        logger,
		dialerOptions: options.DialerOptions,
		builtCfg:      builtCfg,
		readyCh:       make(chan struct{}),
		closedCh:      make(chan struct{}),
	}, nil
}

func (o *Outbound) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStatePostStart {
		return nil
	}
	o.builtCfg.setControl(buildSocketControl(o.ctx, o.dialerOptions))
	runCtx, cancel := context.WithCancel(o.ctx)
	o.cancel = cancel
	o.app = newNullPacketIO()
	o.wg.Add(1)
	go o.startLoop(runCtx)
	return nil
}

func (o *Outbound) startLoop(ctx context.Context) {
	defer o.wg.Done()
	for {
		addrs, err := resolveUDPAddrs(ctx, o.builtCfg.rawAddrs)
		if err != nil {
			o.mu.Lock()
			o.startErr = err
			o.mu.Unlock()
			o.logger.Warn("resolve tsubasa server failed: ", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		var client *relay.Client
		if o.builtCfg.useVia {
			client = relay.NewCarriedClientVia(o.app, addrs, o.builtCfg.hopCfg, o.builtCfg.cfg, o.builtCfg.keepalive)
		} else {
			client = relay.NewPacketClient(o.app, addrs, o.builtCfg.cfg, o.builtCfg.keepalive)
		}

		o.mu.Lock()
		o.client = client
		o.mu.Unlock()

		if err := client.Start(ctx); err != nil {
			o.mu.Lock()
			o.startErr = err
			o.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			o.logger.Warn("start tsubasa client failed: ", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		o.mu.Lock()
		o.startErr = nil
		o.mu.Unlock()
		close(o.readyCh)
		o.logger.Info("tsubasa outbound connected (streams=", client.StreamsAvailable(), ", datagrams=", client.DatagramsAvailable(), ")")

		<-ctx.Done()
		client.Wait()
		return
	}
}

func (o *Outbound) waitClient(ctx context.Context) (*relay.Client, error) {
	select {
	case <-o.readyCh:
		o.mu.Lock()
		client := o.client
		o.mu.Unlock()
		if client == nil {
			return nil, E.New("tsubasa client is not initialized")
		}
		return client, nil
	case <-o.closedCh:
		return nil, net.ErrClosed
	case <-ctx.Done():
		o.mu.Lock()
		lastErr := o.startErr
		o.mu.Unlock()
		if lastErr != nil {
			return nil, E.Cause(lastErr, "tsubasa client not ready")
		}
		return nil, ctx.Err()
	}
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination

	client, err := o.waitClient(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
		conn, err := client.OpenStream(formatDestination(destination))
		if err != nil {
			if err == relay.ErrNoStreams {
				return nil, E.New("tsubasa server does not have -streams enabled (use tsubasa endpoint for packet-only VPN servers)")
			}
			return nil, err
		}
		return conn, nil
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		flow, err := client.OpenUDP(formatDestination(destination))
		if err != nil {
			if err == relay.ErrNoStreams {
				return nil, E.New("tsubasa server does not support UDP datagrams on streams")
			}
			return nil, err
		}
		return &datagramNetConn{flow: flow, remote: normalizeUDPAddr(destination)}, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination

	client, err := o.waitClient(ctx)
	if err != nil {
		return nil, err
	}
	if !client.DatagramsAvailable() {
		return nil, E.New("tsubasa server does not support UDP datagrams on streams")
	}
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return newTsubasaPacketConn(client), nil
}

func (o *Outbound) Close() error {
	o.closeOnce.Do(func() {
		close(o.closedCh)
		if o.cancel != nil {
			o.cancel()
		}
		if o.app != nil {
			o.app.WakeRead()
			_ = o.app.Close()
		}
		o.wg.Wait()
	})
	return nil
}
