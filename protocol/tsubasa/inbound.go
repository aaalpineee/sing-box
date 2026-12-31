package tsubasa

import (
	"context"
	stdlog "log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TsubasaInboundOptions](registry, C.TypeTsubasa, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	detour     string
	listenAddr string
	transport  string
	reusePort  bool
	cfg        relay.Config

	wire      interface{ Close() error }
	server    *relay.Server
	localAddr net.Addr
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaInboundOptions) (adapter.Inbound, error) {
	listenAddr, err := buildListenAddr(options)
	if err != nil {
		return nil, err
	}
	cfg, transport, err := buildServerConfig(options, logger)
	if err != nil {
		return nil, err
	}
	in := &Inbound{
		Adapter:    inbound.NewAdapter(C.TypeTsubasa, tag),
		ctx:        ctx,
		router:     router,
		logger:     logger,
		detour:     options.Detour,
		listenAddr: listenAddr,
		transport:  transport,
		reusePort:  options.ReuseAddr || options.Workers > 1,
		cfg:        cfg,
	}
	in.cfg.Dial = in.dialToRouter
	return in, nil
}

func buildListenAddr(options option.TsubasaInboundOptions) (string, error) {
	host := ""
	if options.Listen != nil {
		addr := options.Listen.Build(netip.IPv4Unspecified())
		if addr.IsValid() && !addr.IsUnspecified() {
			host = addr.String()
		}
	}
	if ports := strings.TrimSpace(options.ListenPorts); ports != "" {
		if options.ListenPort != 0 {
			return "", E.New("`listen_ports` conflicts with `listen_port`")
		}
		var listenAddr string
		if strings.Contains(ports, ":") {
			listenAddr = ports
		} else {
			listenAddr = net.JoinHostPort(host, ports)
		}
		if err := validateListenRange(listenAddr); err != nil {
			return "", E.Cause(err, "invalid `listen_ports`")
		}
		return listenAddr, nil
	}
	if options.ListenPort == 0 {
		return "", E.New("missing `listen_port` or `listen_ports`")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(options.ListenPort))), nil
}

func validateListenRange(addr string) error {
	_, portPart, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if firstStr, lastStr, ok := strings.Cut(portPart, "-"); ok {
		first, err := strconv.Atoi(firstStr)
		if err != nil || first <= 0 || first > 65535 {
			return E.New("invalid start port: ", firstStr)
		}
		last, err := strconv.Atoi(lastStr)
		if err != nil || last <= 0 || last > 65535 {
			return E.New("invalid end port: ", lastStr)
		}
		if last < first {
			return E.New("end port ", last, " is less than start port ", first)
		}
		return nil
	}
	port, err := strconv.Atoi(portPart)
	if err != nil || port <= 0 || port > 65535 {
		return E.New("invalid port: ", portPart)
	}
	return nil
}

func buildServerConfig(options option.TsubasaInboundOptions, logger log.ContextLogger) (relay.Config, string, error) {
	var peers []relay.Peer
	if options.Password != "" {
		peers = append(peers, relay.Peer{
			Name:        "",
			PSK:         crypto.DerivePSK(options.Password),
			StreamsOnly: true,
		})
	}
	for i, user := range options.Users {
		if user.Password == "" {
			return relay.Config{}, "", E.New("missing `password` for user at index ", i)
		}
		peers = append(peers, relay.Peer{
			Name:        user.Name,
			PSK:         crypto.DerivePSK(user.Password),
			StreamsOnly: true,
		})
	}
	if len(peers) == 0 {
		return relay.Config{}, "", E.New("missing `password` or `users`")
	}

	windowStr := options.Window
	if windowStr == "" {
		windowStr = "auto"
	}
	win, err := relay.ParseWindowIPTotal(windowStr)
	if err != nil {
		return relay.Config{}, "", E.Cause(err, "parse window")
	}

	policyStr := options.Policy
	if policyStr == "" {
		policyStr = "auto"
	}
	pol, err := relay.ParsePolicy(policyStr)
	if err != nil {
		return relay.Config{}, "", E.Cause(err, "parse policy")
	}

	maxRate, err := relay.ParseRate(options.MaxRate)
	if err != nil {
		return relay.Config{}, "", E.Cause(err, "parse max_rate")
	}

	mtu := options.MTU
	if mtu <= 0 {
		mtu = defaultWireMTU
	}

	reorder := true
	if options.Reorder != nil {
		reorder = *options.Reorder
	}

	var fecCfg relay.FECConfig
	if options.FEC != nil {
		harq := true
		if options.FEC.HARQ != nil {
			harq = *options.FEC.HARQ
		}
		fecCfg = relay.FECConfig{
			Enabled:        options.FEC.Enabled,
			MaxGen:         options.FEC.MaxGen,
			MinRedundancy:  options.FEC.MinRedundancy,
			MaxRedundancy:  options.FEC.MaxRedundancy,
			ResidualTarget: options.FEC.ResidualTarget,
			FlushInterval:  options.FEC.FlushInterval.Build(),
			AdaptInterval:  options.FEC.AdaptInterval.Build(),
			HARQ:           harq,
		}
		if fecCfg.MaxGen == 0 {
			fecCfg.MaxGen = 16
		}
		if fecCfg.ResidualTarget == 0 {
			fecCfg.ResidualTarget = 0.001
		}
	}

	transport := strings.ToLower(strings.TrimSpace(options.Transport))
	if transport == "" {
		transport = "udp"
	}
	if transport == "faketcp-auto" {
		transport = "auto"
	}

	stdLogger := stdlog.New(logWriter{logger: logger}, "", 0)

	cfg := relay.Config{
		Peers:            peers,
		Win:              win,
		MaxWire:          mtu,
		Policy:           pol,
		Idle:             options.Idle.Build(),
		Workers:          options.Workers,
		FEC:              fecCfg,
		CC:               options.CC,
		Measure:          options.CC,
		ObfsPrefix:       options.ObfsPrefix,
		Look:             strings.ToLower(strings.TrimSpace(options.Look)),
		LookTarget:       strings.TrimSpace(options.LookTarget),
		Transport:        transport,
		Reorder:          reorder,
		ReorderHold:      options.ReorderHold.Build(),
		ReorderDepth:     options.ReorderDepth,
		Logger:           stdLogger,
		Streams:          true,
		NoTailRepair:     options.NoTailRepair,
		StreamWindow:     options.StreamWindow,
		ConnWindow:       options.ConnWindow,
		MaxRate:          maxRate,
		StreamSendBuffer: options.StreamSendBuffer,
	}
	if err := cfg.Validate(); err != nil {
		return relay.Config{}, "", E.Cause(err, "validate tsubasa inbound config")
	}
	return cfg, transport, nil
}

func (h *Inbound) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}

	var (
		wire interface {
			LocalAddr() net.Addr
			Close() error
		}
		err error
	)

	switch h.transport {
	case "auto":
		udpWire, udpErr := relay.ListenPorts(h.listenAddr, h.reusePort)
		if udpErr != nil {
			return E.Cause(udpErr, "listen tsubasa UDP on ", h.listenAddr)
		}
		fakeWire, fakeErr := relay.ListenFakeTCP(h.listenAddr)
		if fakeErr != nil {
			h.logger.Warn("tsubasa fake-TCP unavailable on ", h.listenAddr, ", falling back to UDP: ", fakeErr)
			h.cfg.Transport = "udp"
			wire = udpWire
			h.server = relay.NewServer(udpWire, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, h.cfg)
		} else {
			joined := relay.JoinFakeTCP(udpWire, fakeWire)
			wire = joined
			h.server = relay.NewServer(joined, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, h.cfg)
		}
	default:
		w, listenErr := relay.ListenWire(h.listenAddr, h.transport, h.reusePort)
		if listenErr != nil {
			return E.Cause(listenErr, "listen tsubasa on ", h.listenAddr)
		}
		wire = w
		h.server = relay.NewServer(w, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, h.cfg)
	}
	_ = err

	h.wire = wire
	h.localAddr = wire.LocalAddr()
	runCtx, cancel := context.WithCancel(h.ctx)
	h.cancel = cancel

	h.logger.Info("tsubasa server started at ", h.localAddr, " (transport=", h.cfg.Transport, ", users=", len(h.cfg.Peers), ")")

	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		if runErr := h.server.Run(runCtx); runErr != nil && runCtx.Err() == nil {
			h.logger.Error("tsubasa server stopped with error: ", runErr)
		}
	}()
	return nil
}

func (h *Inbound) Close() error {
	h.closeOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.wire != nil {
			_ = h.wire.Close()
		}
		h.wg.Wait()
	})
	return nil
}

func (h *Inbound) dialToRouter(ctx context.Context, network, addr string) (net.Conn, error) {
	destination := M.ParseSocksaddr(addr)
	if !destination.IsValid() {
		return nil, E.New("invalid destination address: ", addr)
	}

	routeCtx := log.ContextWithNewID(h.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.detour
	metadata.Destination = destination.Unwrap()
	if h.localAddr != nil {
		metadata.Source = M.SocksaddrFromNet(h.localAddr)
	}
	if userName, _ := relay.DialUser(ctx); userName != "" {
		metadata.User = userName
	}

	switch N.NetworkName(network) {
	case N.NetworkTCP:
		if metadata.User != "" {
			h.logger.InfoContext(routeCtx, "[", metadata.User, "] inbound connection to ", metadata.Destination)
		} else {
			h.logger.InfoContext(routeCtx, "inbound connection to ", metadata.Destination)
		}
		relaySide, routerSide := newStreamPipe(h.localAddr, destination.TCPAddr())
		go h.router.RouteConnectionEx(routeCtx, routerSide, metadata, func(err error) {
			_ = routerSide.Close()
		})
		return relaySide, nil

	case N.NetworkUDP:
		if metadata.User != "" {
			h.logger.InfoContext(routeCtx, "[", metadata.User, "] inbound packet connection to ", metadata.Destination)
		} else {
			h.logger.InfoContext(routeCtx, "inbound packet connection to ", metadata.Destination)
		}
		relaySide, routerSide := newDatagramPipe(h.localAddr, metadata.Destination)
		go h.router.RoutePacketConnectionEx(routeCtx, routerSide, metadata, func(err error) {
			_ = routerSide.Close()
		})
		return relaySide, nil

	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}
