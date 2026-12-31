package tsubasa

import (
	"context"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const (
	defaultWireMTU   = 1452
	defaultKeepalive = 15 * time.Second
)

type builtClientConfig struct {
	cfg       relay.Config
	hopCfg    relay.Config
	useVia    bool
	rawAddrs  []string
	keepalive time.Duration
}

type logWriter struct {
	logger log.ContextLogger
}

func (w logWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" && w.logger != nil {
		w.logger.Debug(msg)
	}
	return len(p), nil
}

func buildClientConfig(options option.TsubasaClientOptions, logger log.ContextLogger, inner []netip.Prefix, defaultRests bool) (*builtClientConfig, error) {
	if options.Password == "" {
		return nil, E.New("missing `password`")
	}

	rawServers := collectRawServers(options)
	rawVia := collectStrings(options.Via)
	if len(rawVia) > 0 && len(rawServers) > 0 {
		return nil, E.New("`via` conflicts with `server` / `servers`")
	}
	if len(rawVia) == 0 && len(rawServers) == 0 {
		return nil, E.New("missing `server` / `servers` or `via`")
	}
	if len(rawVia) > 0 && options.ViaPassword == "" {
		return nil, E.New("missing `via_password` when `via` is set")
	}

	windowStr := options.Window
	if windowStr == "" {
		windowStr = "auto"
	}
	win, err := relay.ParseWindowIPTotal(windowStr)
	if err != nil {
		return nil, E.Cause(err, "parse window")
	}

	policyStr := options.Policy
	if policyStr == "" {
		policyStr = "auto"
	}
	pol, err := relay.ParsePolicy(policyStr)
	if err != nil {
		return nil, E.Cause(err, "parse policy")
	}

	hopDur, err := relay.ParseHop(options.Hop)
	if err != nil {
		return nil, E.Cause(err, "parse hop")
	}

	mtu := options.MTU
	if mtu <= 0 {
		mtu = defaultWireMTU
	}

	calibrate := true
	if options.Calibrate != nil {
		calibrate = *options.Calibrate
	}
	pmtu := true
	if options.PMTU != nil {
		pmtu = *options.PMTU
	}
	reorder := true
	if options.Reorder != nil {
		reorder = *options.Reorder
	}
	rests := defaultRests
	if options.Rests != nil {
		rests = *options.Rests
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

	var also []netip.AddrPort
	for _, entry := range options.Also {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if ap, parseErr := netip.ParseAddrPort(entry); parseErr == nil {
			also = append(also, ap)
			continue
		}
		if addr, parseErr := netip.ParseAddr(entry); parseErr == nil {
			also = append(also, netip.AddrPortFrom(addr, 0))
			continue
		}
		return nil, E.New("invalid `also` address: ", entry)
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
		PSK:              crypto.DerivePSK(options.Password),
		Win:              win,
		MaxWire:          mtu,
		Policy:           pol,
		Calibrate:        calibrate,
		FEC:              fecCfg,
		CC:               options.CC,
		Measure:          options.CC,
		Obfs:             options.Obfs,
		ObfsPrefix:       options.ObfsPrefix,
		Look:             strings.ToLower(strings.TrimSpace(options.Look)),
		LookName:         strings.TrimSpace(options.LookName),
		Also:             also,
		Transport:        transport,
		Reorder:          reorder,
		ReorderHold:      options.ReorderHold.Build(),
		ReorderDepth:     options.ReorderDepth,
		Logger:           stdLogger,
		Paths:            options.Paths,
		Hop:              hopDur,
		Rests:            rests,
		Inner:            inner,
		NoTailRepair:     options.NoTailRepair,
		StreamWindow:     options.StreamWindow,
		ConnWindow:       options.ConnWindow,
		StreamSendBuffer: options.StreamSendBuffer,
	}
	cfg.Calib.DiscoverMTU = pmtu
	cfg.Calib.Logger = stdLogger

	keepalive := options.Keepalive.Build()
	if keepalive <= 0 {
		keepalive = defaultKeepalive
	}

	result := &builtClientConfig{
		cfg:       cfg,
		keepalive: keepalive,
	}

	if len(rawVia) > 0 {
		hopCfg := cfg
		hopCfg.PSK = crypto.DerivePSK(options.ViaPassword)
		hopCfg.Inner = nil
		if err := hopCfg.Validate(); err != nil {
			return nil, E.Cause(err, "validate via hop config")
		}
		endCfg := cfg
		endCfg.Obfs = false
		endCfg.ObfsPrefix = ""
		endCfg.Look = ""
		endCfg.LookName = ""
		endCfg.Transport = "udp"
		endCfg.Also = nil
		endCfg.Paths = 1
		if err := endCfg.Validate(); err != nil {
			return nil, E.Cause(err, "validate end session config")
		}
		result.useVia = true
		result.hopCfg = hopCfg
		result.cfg = endCfg
		result.rawAddrs = rawVia
		return result, nil
	}

	if err := cfg.Validate(); err != nil {
		return nil, E.Cause(err, "validate tsubasa config")
	}
	result.rawAddrs = rawServers
	return result, nil
}

func collectRawServers(options option.TsubasaClientOptions) []string {
	var list []string
	if options.Server != "" {
		serverAddr := options.ServerOptions.Build()
		if serverAddr.Port == 0 {
			list = append(list, net.JoinHostPort(options.Server, "15300"))
		} else {
			list = append(list, serverAddr.String())
		}
	}
	list = append(list, collectStrings(options.Servers)...)
	return list
}

func collectStrings(items []string) []string {
	var out []string
	for _, item := range items {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func resolveUDPAddrs(ctx context.Context, rawAddrs []string) ([]*net.UDPAddr, error) {
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	addrs := make([]*net.UDPAddr, 0, len(rawAddrs))
	for _, raw := range rawAddrs {
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			return nil, E.Cause(err, "invalid server address ", raw)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, E.New("invalid server port in ", raw)
		}
		if ip := M.ParseAddr(host); ip.IsValid() {
			addrs = append(addrs, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(port))))
			continue
		}
		if dnsRouter != nil {
			resolved, lookupErr := dnsRouter.Lookup(ctx, host, adapter.DNSQueryOptions{})
			if lookupErr == nil && len(resolved) > 0 {
				addrs = append(addrs, net.UDPAddrFromAddrPort(netip.AddrPortFrom(resolved[0].Unmap(), uint16(port))))
				continue
			}
		}
		udpAddr, err := net.ResolveUDPAddr("udp", raw)
		if err != nil {
			return nil, E.Cause(err, "resolve server ", raw)
		}
		addrs = append(addrs, udpAddr)
	}
	if len(addrs) == 0 {
		return nil, E.New("no resolved tsubasa server addresses")
	}
	return addrs, nil
}

// nullPacketIO implements relay.PacketIO and relay.ReadWaker for stream-only
// outbounds that do not carry raw L3 IP packets.
type nullPacketIO struct {
	wake      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newNullPacketIO() *nullPacketIO {
	return &nullPacketIO{
		wake:   make(chan struct{}, 1),
		closed: make(chan struct{}),
	}
}

func (n *nullPacketIO) ReadPacket() ([]byte, error) {
	select {
	case <-n.closed:
		return nil, io.EOF
	case <-n.wake:
		return nil, relay.ErrNoPacket
	}
}

func (n *nullPacketIO) WritePacket([]byte) error {
	return nil
}

func (n *nullPacketIO) WakeRead() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *nullPacketIO) Close() error {
	n.closeOnce.Do(func() {
		close(n.closed)
	})
	return nil
}

func (b *builtClientConfig) setControl(ctrl func(network, address string, c syscall.RawConn) error) {
	if b.useVia {
		b.hopCfg.Control = ctrl
	} else {
		b.cfg.Control = ctrl
	}
}

func buildSocketControl(ctx context.Context, options option.DialerOptions) func(network, address string, c syscall.RawConn) error {
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)

	var (
		controlFunc     control.Func
		interfaceFinder control.InterfaceFinder
	)
	if networkManager != nil {
		interfaceFinder = networkManager.InterfaceFinder()
	} else {
		interfaceFinder = control.NewDefaultInterfaceFinder()
	}

	if options.BindInterface != "" {
		controlFunc = control.Append(controlFunc, control.BindToInterface(interfaceFinder, options.BindInterface, -1))
	}
	if options.RoutingMark > 0 && C.IsLinux {
		controlFunc = control.Append(controlFunc, control.RoutingMark(uint32(options.RoutingMark)))
	}

	disableDefaultBind := options.BindInterface != "" || options.Inet4BindAddress != nil || options.Inet6BindAddress != nil
	if networkManager != nil {
		defaultOptions := networkManager.DefaultOptions()
		if defaultOptions.BindInterface != "" && !disableDefaultBind {
			controlFunc = control.Append(controlFunc, control.BindToInterface(networkManager.InterfaceFinder(), defaultOptions.BindInterface, -1))
		} else if (networkManager.AutoDetectInterface() || (platformInterface != nil && platformInterface.UsePlatformAutoDetectInterfaceControl())) && !disableDefaultBind {
			if platformInterface != nil && platformInterface.UsePlatformNetworkInterfaces() {
				controlFunc = control.Append(controlFunc, networkManager.ProtectFunc())
			} else {
				controlFunc = control.Append(controlFunc, networkManager.AutoDetectInterfaceFunc())
			}
		}
		if options.RoutingMark == 0 && defaultOptions.RoutingMark != 0 && C.IsLinux {
			controlFunc = control.Append(controlFunc, control.RoutingMark(defaultOptions.RoutingMark))
		}
		controlFunc = control.Append(controlFunc, networkManager.AutoRedirectOutputMarkFunc())
	}
	if options.ProtectPath != "" {
		controlFunc = control.Append(controlFunc, control.ProtectPath(options.ProtectPath))
	}
	controlFunc = control.Append(controlFunc, control.DisableUDPNetReset())
	if controlFunc == nil {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		return controlFunc(network, address, c)
	}
}

func formatDestination(destination M.Socksaddr) string {
	return fmt.Sprintf("%s", destination.String())
}
