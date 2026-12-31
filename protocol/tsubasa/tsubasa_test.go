//go:build with_gvisor

package tsubasa_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tsubasa"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func startEchoTCP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startEchoUDP(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func startTsubasaTestServer(t *testing.T, password string) (string, func()) {
	t.Helper()
	wireConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cfg := relay.Config{
		PSK:     crypto.DerivePSK(password),
		MaxWire: 1452,
		Streams: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	srv := relay.NewServer(wireConn, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		if err := srv.Run(ctx); err != nil && ctx.Err() == nil {
			t.Logf("relay.Server.Run error: %v", err)
		}
	}()
	return wireConn.LocalAddr().String(), func() {
		cancel()
		_ = wireConn.Close()
	}
}

func TestConfigUnmarshal(t *testing.T) {
	ctx := include.Context(context.Background())
	raw := `{
		"outbounds": [
			{
				"type": "tsubasa",
				"tag": "ts-out",
				"server": "127.0.0.1",
				"server_port": 15300,
				"password": "secret-password",
				"obfs": true,
				"obfs_prefix": "tls",
				"fec": {
					"enabled": true,
					"max_gen": 16
				}
			}
		],
		"endpoints": [
			{
				"type": "tsubasa",
				"tag": "ts-ep",
				"server": "127.0.0.1",
				"server_port": 15300,
				"password": "secret-password",
				"address": ["10.9.0.2/24"],
				"tun_mtu": 1380,
				"streams": true
			}
		]
	}`
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(raw), &opts); err != nil {
		t.Fatalf("unmarshal options failed: %v", err)
	}
	if len(opts.Outbounds) != 1 || opts.Outbounds[0].Type != "tsubasa" {
		t.Fatalf("unexpected outbounds: %+v", opts.Outbounds)
	}
	if len(opts.Endpoints) != 1 || opts.Endpoints[0].Type != "tsubasa" {
		t.Fatalf("unexpected endpoints: %+v", opts.Endpoints)
	}
}

func TestOutboundTCPAndUDP(t *testing.T) {
	const password = "test-tsubasa-password-123"
	tcpEchoAddr, stopTCP := startEchoTCP(t)
	defer stopTCP()
	udpEchoAddr, stopUDP := startEchoUDP(t)
	defer stopUDP()
	srvAddr, stopSrv := startTsubasaTestServer(t, password)
	defer stopSrv()

	host, portStr, err := net.SplitHostPort(srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(net.JoinHostPort(host, portStr))

	calibrateFalse := false
	opts := option.TsubasaOutboundOptions{
		TsubasaClientOptions: option.TsubasaClientOptions{
			ServerOptions: option.ServerOptions{
				Server:     ap.Addr().String(),
				ServerPort: ap.Port(),
			},
			Password:  password,
			Window:    "none",
			Calibrate: &calibrateFalse,
		},
	}

	ctx := include.Context(context.Background())
	ob, err := tsubasa.NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "ts-out", opts)
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	tsOut := ob.(*tsubasa.Outbound)
	if err := tsOut.Start(adapter.StartStatePostStart); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer tsOut.Close()

	// Test TCP over tsubasa stream
	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tcpTarget := M.ParseSocksaddr(tcpEchoAddr)
	conn, err := tsOut.DialContext(dialCtx, N.NetworkTCP, tcpTarget)
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello tsubasa outbound tcp!")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("TCP Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TCP ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo mismatch: got %q want %q", got, payload)
	}

	// Test UDP over tsubasa datagram flow
	udpTarget := M.ParseSocksaddr(udpEchoAddr)
	pc, err := tsOut.ListenPacket(dialCtx, udpTarget)
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	defer pc.Close()

	udpMsg := []byte("hello tsubasa outbound udp!")
	if _, err := pc.WriteTo(udpMsg, udpTarget.UDPAddr()); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("UDP echo mismatch: got %q want %q", buf[:n], udpMsg)
	}
}

func TestEndpointTCPAndUDP(t *testing.T) {
	const password = "test-tsubasa-ep-password-456"
	tcpEchoAddr, stopTCP := startEchoTCP(t)
	defer stopTCP()
	udpEchoAddr, stopUDP := startEchoUDP(t)
	defer stopUDP()
	srvAddr, stopSrv := startTsubasaTestServer(t, password)
	defer stopSrv()

	ap := netip.MustParseAddrPort(srvAddr)
	calibrateFalse := false
	streamsTrue := true
	datagramsTrue := true

	opts := option.TsubasaEndpointOptions{
		TsubasaClientOptions: option.TsubasaClientOptions{
			ServerOptions: option.ServerOptions{
				Server:     ap.Addr().String(),
				ServerPort: ap.Port(),
			},
			Password:  password,
			Window:    "none",
			Calibrate: &calibrateFalse,
		},
		Address:   badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.9.0.2/24")},
		TunMTU:    1380,
		Streams:   &streamsTrue,
		Datagrams: &datagramsTrue,
	}

	ctx := include.Context(context.Background())
	ep, err := tsubasa.NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "ts-ep", opts)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	tsEp := ep.(*tsubasa.Endpoint)
	if err := tsEp.Start(adapter.StartStateStart); err != nil {
		t.Fatalf("Start(Start): %v", err)
	}
	if err := tsEp.Start(adapter.StartStatePostStart); err != nil {
		t.Fatalf("Start(PostStart): %v", err)
	}
	defer tsEp.Close()

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Test TCP
	conn, err := tsEp.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr(tcpEchoAddr))
	if err != nil {
		t.Fatalf("Endpoint DialContext TCP: %v", err)
	}
	defer conn.Close()
	payload := []byte("hello tsubasa endpoint tcp!")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Endpoint TCP Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("Endpoint TCP ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("Endpoint TCP mismatch: got %q want %q", got, payload)
	}

	// Test UDP
	udpTarget := M.ParseSocksaddr(udpEchoAddr)
	pc, err := tsEp.ListenPacket(dialCtx, udpTarget)
	if err != nil {
		t.Fatalf("Endpoint ListenPacket UDP: %v", err)
	}
	defer pc.Close()
	udpMsg := []byte("hello tsubasa endpoint udp!")
	if _, err := pc.WriteTo(udpMsg, udpTarget.UDPAddr()); err != nil {
		t.Fatalf("Endpoint UDP WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("Endpoint UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("Endpoint UDP mismatch: got %q want %q", buf[:n], udpMsg)
	}
}

type mockInboundRouter struct {
	adapter.Router
	mu    sync.Mutex
	users []string
}

func (r *mockInboundRouter) recordUser(user string) {
	r.mu.Lock()
	r.users = append(r.users, user)
	r.mu.Unlock()
}

func (r *mockInboundRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.recordUser(metadata.User)
	upstream, err := net.DialTimeout("tcp", metadata.Destination.String(), 5*time.Second)
	if err != nil {
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = upstream.Close()
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func (r *mockInboundRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.recordUser(metadata.User)
	upstream, err := net.DialTimeout("udp", metadata.Destination.String(), 5*time.Second)
	if err != nil {
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		b := buf.NewPacket()
		defer b.Release()
		for {
			b.Reset()
			_, err := conn.ReadPacket(b)
			if err != nil {
				return
			}
			if _, err := upstream.Write(b.Bytes()); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		tmp := make([]byte, 65535)
		for {
			n, err := upstream.Read(tmp)
			if err != nil {
				return
			}
			pkt := buf.NewSize(n)
			_, _ = pkt.Write(tmp[:n])
			if err := conn.WritePacket(pkt, metadata.Destination); err != nil {
				return
			}
		}
	}()
	<-done
	_ = upstream.Close()
	_ = conn.Close()
	<-done
	if onClose != nil {
		onClose(nil)
	}
}

func freeLocalUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()
	return port
}

func TestInboundConfigUnmarshal(t *testing.T) {
	ctx := include.Context(context.Background())
	raw := `{
		"inbounds": [
			{
				"type": "tsubasa",
				"tag": "ts-in",
				"listen": "0.0.0.0",
				"listen_ports": "15300-15307",
				"users": [
					{ "name": "alice", "password": "alice-password" },
					{ "name": "bob", "password": "bob-password" }
				],
				"transport": "auto",
				"look": "quic",
				"look_target": "www.cloudflare.com:443",
				"max_rate": "100M",
				"fec": {
					"enabled": true,
					"max_gen": 16
				}
			}
		]
	}`
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(raw), &opts); err != nil {
		t.Fatalf("unmarshal inbound options failed: %v", err)
	}
	if len(opts.Inbounds) != 1 || opts.Inbounds[0].Type != "tsubasa" {
		t.Fatalf("unexpected inbounds: %+v", opts.Inbounds)
	}
}

func TestInboundOutboundTCPAndUDP(t *testing.T) {
	const alicePassword = "alice-tsubasa-inbound-pass"
	tcpEchoAddr, stopTCP := startEchoTCP(t)
	defer stopTCP()
	udpEchoAddr, stopUDP := startEchoUDP(t)
	defer stopUDP()

	listenPort := freeLocalUDPPort(t)
	listenAddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	mockRouter := &mockInboundRouter{}

	inOpts := option.TsubasaInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: listenPort,
		},
		Users: []option.TsubasaUser{
			{Name: "alice", Password: alicePassword},
		},
		Window: "none",
	}

	ctx := include.Context(context.Background())
	in, err := tsubasa.NewInbound(ctx, mockRouter, log.NewNOPFactory().Logger(), "ts-in", inOpts)
	if err != nil {
		t.Fatalf("NewInbound: %v", err)
	}
	tsIn := in.(*tsubasa.Inbound)
	if err := tsIn.Start(adapter.StartStateStart); err != nil {
		t.Fatalf("Inbound Start: %v", err)
	}
	defer tsIn.Close()

	calibrateFalse := false
	outOpts := option.TsubasaOutboundOptions{
		TsubasaClientOptions: option.TsubasaClientOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: listenPort,
			},
			Password:  alicePassword,
			Window:    "none",
			Calibrate: &calibrateFalse,
		},
	}
	ob, err := tsubasa.NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "ts-out", outOpts)
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	tsOut := ob.(*tsubasa.Outbound)
	if err := tsOut.Start(adapter.StartStatePostStart); err != nil {
		t.Fatalf("Outbound Start: %v", err)
	}
	defer tsOut.Close()

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. TCP end-to-end: sing-box Outbound -> sing-box Inbound -> mockRouter -> TCP echo
	conn, err := tsOut.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr(tcpEchoAddr))
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	payload := []byte("hello sing-box tsubasa inbound tcp!")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("TCP Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TCP ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo mismatch: got %q want %q", got, payload)
	}
	_ = conn.Close()

	// 2. UDP end-to-end: sing-box Outbound -> sing-box Inbound -> mockRouter -> UDP echo
	udpTarget := M.ParseSocksaddr(udpEchoAddr)
	pc, err := tsOut.ListenPacket(dialCtx, udpTarget)
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	udpMsg := []byte("hello sing-box tsubasa inbound udp!")
	if _, err := pc.WriteTo(udpMsg, udpTarget.UDPAddr()); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 1024)
	n, _, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(rbuf[:n], udpMsg) {
		t.Fatalf("UDP echo mismatch: got %q want %q", rbuf[:n], udpMsg)
	}
	_ = pc.Close()

	// 3. Verify authenticated multi-user metadata reached the router
	mockRouter.mu.Lock()
	defer mockRouter.mu.Unlock()
	if len(mockRouter.users) < 2 {
		t.Fatalf("expected at least 2 routed connections, got %d", len(mockRouter.users))
	}
	for _, u := range mockRouter.users {
		if u != "alice" {
			t.Fatalf("expected routed user %q, got %q", "alice", u)
		}
	}
}
