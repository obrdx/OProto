// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/obrdx/OProto/internal/relay"

	"github.com/sagernet/sing/common/buf"
)

// Dialer abstracts an OProto transport client (TCP, QUIC, or Dual).
type Dialer interface {
	OpenStream(ctx context.Context, target string) (net.Conn, error)
	OpenPacket(ctx context.Context, target string, packetAddr bool) (relay.PacketFlow, error)
}

// Protocol selects which local proxy protocol(s) MixedServer accepts.
type Protocol string

const (
	ProtocolMixed  Protocol = "mixed"
	ProtocolSOCKS5 Protocol = "socks5"
	ProtocolHTTP   Protocol = "http"
)

// ParseProtocol validates and normalizes a local proxy protocol string.
func ParseProtocol(raw string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "mixed", "auto":
		return ProtocolMixed, nil
	case "socks", "socks5":
		return ProtocolSOCKS5, nil
	case "http", "https":
		return ProtocolHTTP, nil
	default:
		return "", fmt.Errorf("invalid proxy_mode %q (expected mixed, socks5, or http)", raw)
	}
}

// MixedOptions configures the single-port SOCKS5 + HTTP proxy listener.
type MixedOptions struct {
	Listen         string
	Protocol       Protocol // mixed (default), socks5, or http
	Username       string
	Password       string
	MaxConnections int
	UDPIdleTimeout time.Duration
	AllowUDP       bool
	Router         *Router
	OnConnect      func(proto, target string)
}

// MixedServer serves SOCKS5 (TCP + Full Cone UDP ASSOCIATE) and HTTP/HTTPS proxy
// simultaneously on one TCP listen address.
type MixedServer struct {
	opts         MixedOptions
	dialer       Dialer
	directDialer *net.Dialer
	udpDNS       *relay.UDPDNSCache
	activeConn   atomic.Int64
	totalConn    atomic.Uint64
	proxyConn    atomic.Uint64
	directConn   atomic.Uint64
	blockedConn  atomic.Uint64
	upBytes      atomic.Int64
	downBytes    atomic.Int64
}

func NewMixedServer(dialer Dialer, opts MixedOptions) *MixedServer {
	if opts.Protocol == "" {
		opts.Protocol = ProtocolMixed
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 8192
	}
	if opts.UDPIdleTimeout <= 0 {
		opts.UDPIdleTimeout = relay.DefaultUDPIdleTimeout
	}
	return &MixedServer{
		opts:         opts,
		dialer:       dialer,
		directDialer: relay.NewDialer(15 * time.Second),
		udpDNS:       relay.NewUDPDNSCache(30*time.Second, 2048),
	}
}

type ProxyStats struct {
	Protocol           Protocol `json:"protocol"`
	ActiveConnections  int64    `json:"active_connections"`
	TotalConnections   uint64   `json:"total_connections"`
	ProxyConnections   uint64   `json:"proxy_connections"`
	DirectConnections  uint64   `json:"direct_connections"`
	BlockedConnections uint64   `json:"blocked_connections"`
	UpBytes            int64    `json:"up_bytes"`
	DownBytes          int64    `json:"down_bytes"`
}

func (s *MixedServer) Stats() ProxyStats {
	return ProxyStats{
		Protocol:           s.opts.Protocol,
		ActiveConnections:  s.activeConn.Load(),
		TotalConnections:   s.totalConn.Load(),
		ProxyConnections:   s.proxyConn.Load(),
		DirectConnections:  s.directConn.Load(),
		BlockedConnections: s.blockedConn.Load(),
		UpBytes:            s.upBytes.Load(),
		DownBytes:          s.downBytes.Load(),
	}
}

func (s *MixedServer) Serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	sem := make(chan struct{}, s.opts.MaxConnections)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				s.handleConn(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (s *MixedServer) handleConn(ctx context.Context, conn net.Conn) {
	s.activeConn.Add(1)
	s.totalConn.Add(1)
	defer s.activeConn.Add(-1)
	defer conn.Close()

	relay.TuneTCPConn(conn, relay.DefaultSocketBuffer)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	br := bufio.NewReaderSize(conn, 4096)
	head, err := br.Peek(1)
	if err != nil {
		return
	}
	if head[0] == 0x05 {
		if s.opts.Protocol == ProtocolHTTP {
			return
		}
		s.handleSOCKS5(ctx, conn, br)
		return
	}
	if s.opts.Protocol == ProtocolSOCKS5 {
		return
	}
	s.handleHTTP(ctx, conn, br)
}

var errRouteBlocked = errors.New("destination blocked by client routing policy")

func (s *MixedServer) dialTCPTarget(ctx context.Context, proto, target string) (net.Conn, RouteAction, error) {
	action := s.opts.Router.Match(target)
	if s.opts.OnConnect != nil {
		label := proto
		if action != RouteProxy {
			label = proto + ":" + action.String()
		}
		s.opts.OnConnect(label, target)
	}
	switch action {
	case RouteBlock:
		s.blockedConn.Add(1)
		return nil, RouteBlock, errRouteBlocked
	case RouteDirect:
		s.directConn.Add(1)
		conn, err := s.directDialer.DialContext(ctx, "tcp", target)
		if err == nil {
			relay.TuneTCPConn(conn, relay.DefaultSocketBuffer)
		}
		return conn, RouteDirect, err
	default:
		s.proxyConn.Add(1)
		conn, err := s.dialer.OpenStream(ctx, target)
		return conn, RouteProxy, err
	}
}

// unwrapBuffered returns raw conn directly when br has no unread bytes so
// relay.Stream hits *net.TCPConn writev(2) zero-copy fast paths.
func unwrapBuffered(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: br}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if half, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return b.Conn.Close()
}

// ForwardTCP runs a direct high-performance TCP port forwarder to target.
func ForwardTCP(ctx context.Context, listener net.Listener, dialer Dialer, target string, maxConns int) error {
	if maxConns <= 0 {
		maxConns = 8192
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		local, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				defer local.Close()
				remote, err := dialer.OpenStream(ctx, target)
				if err != nil {
					return
				}
				defer remote.Close()
				relay.Stream(ctx, local, remote)
			}()
		default:
			_ = local.Close()
		}
	}
}

// ForwardUDP runs a direct UDP port forwarder with per-client Full Cone sessions.
func ForwardUDP(ctx context.Context, listenAddr string, dialer Dialer, target string, idleTimeout time.Duration) error {
	if idleTimeout <= 0 {
		idleTimeout = relay.DefaultUDPIdleTimeout
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer pc.Close()
	relay.TuneUDPConn(pc, relay.DefaultSocketBuffer)

	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()

	type udpSession struct {
		flow     relay.PacketFlow
		lastSeen atomic.Int64
	}
	var (
		mu       sync.Mutex
		sessions = make(map[netip.AddrPort]*udpSession)
		wg       sync.WaitGroup
	)
	defer func() {
		mu.Lock()
		for _, s := range sessions {
			_ = s.flow.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()

	// Reap idle forward sessions.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				mu.Lock()
				for k, s := range sessions {
					if now-s.lastSeen.Load() >= int64(idleTimeout) {
						delete(sessions, k)
						_ = s.flow.Close()
					}
				}
				mu.Unlock()
			}
		}
	}()

	var dstAddr net.Addr
	if ap, err := netip.ParseAddrPort(target); err == nil {
		dstAddr = net.UDPAddrFromAddrPort(ap)
	} else {
		dstAddr = rawTargetAddr(target)
	}

	raw := make([]byte, 65536)
	allocBuf := func(size int) *buf.Buffer { return buf.NewSize(size) }
	for {
		n, clientAP, err := pc.ReadFromUDPAddrPort(raw)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		clientAP = netip.AddrPortFrom(clientAP.Addr().Unmap(), clientAP.Port())
		mu.Lock()
		sess := sessions[clientAP]
		mu.Unlock()
		if sess == nil {
			flow, err := dialer.OpenPacket(ctx, target, true)
			if err != nil {
				continue
			}
			sess = &udpSession{flow: flow}
			sess.lastSeen.Store(time.Now().UnixNano())
			mu.Lock()
			if existing := sessions[clientAP]; existing != nil {
				mu.Unlock()
				_ = flow.Close()
				sess = existing
			} else {
				sessions[clientAP] = sess
				mu.Unlock()
				wg.Add(1)
				go func(key netip.AddrPort, s *udpSession) {
					defer wg.Done()
					defer func() {
						mu.Lock()
						if sessions[key] == s {
							delete(sessions, key)
						}
						mu.Unlock()
						_ = s.flow.Close()
					}()
					for {
						pkts, _, rerr := s.flow.ReadPackets(32, allocBuf)
						if len(pkts) > 0 {
							s.lastSeen.Store(time.Now().UnixNano())
							for _, pkt := range pkts {
								_, _ = pc.WriteToUDPAddrPort(pkt.Bytes(), key)
								pkt.Release()
							}
						}
						if rerr != nil {
							return
						}
					}
				}(clientAP, sess)
			}
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		if _, err := sess.flow.WriteTo(raw[:n], dstAddr); err != nil && !errors.Is(err, io.EOF) {
			mu.Lock()
			if sessions[clientAP] == sess {
				delete(sessions, clientAP)
			}
			mu.Unlock()
			_ = sess.flow.Close()
		}
	}
}

type rawTargetAddr string

func (a rawTargetAddr) Network() string { return "udp" }
func (a rawTargetAddr) String() string  { return string(a) }
