// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
)

const (
	// DefaultUDPIdleTimeout closes idle UDP sessions without per-packet deadline syscalls.
	DefaultUDPIdleTimeout = 90 * time.Second
	maxUDPPacketSize      = 65536
	udpBatchSize          = 32
)

// PacketFlow is implemented by *oproto.TCPFlow and *oproto.DatagramFlow.
type PacketFlow interface {
	net.Conn
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
	ReadPackets(max int, alloc func(int) *buf.Buffer) ([]*buf.Buffer, []net.Addr, error)
	HasPacketAddr() bool
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPPacketSize)
		return &b
	},
}

// Process-wide coarse monotonic timestamp (500ms resolution) so high-PPS UDP loops
// track idle activity with one atomic load/store and zero syscalls per packet.
var (
	coarseClockOnce sync.Once
	coarseClockNano atomic.Int64
)

func coarseNowNano() int64 {
	coarseClockOnce.Do(func() {
		coarseClockNano.Store(time.Now().UnixNano())
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			for t := range ticker.C {
				coarseClockNano.Store(t.UnixNano())
			}
		}()
	})
	return coarseClockNano.Load()
}

// UDPDNSCache caches domain -> netip.Addr resolutions for Full Cone UDP sessions
// so high-PPS streams to domain targets avoid repeated resolver lookups.
type UDPDNSCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	ttl     time.Duration
	maxSize int
}

type dnsCacheEntry struct {
	addr      netip.Addr
	expiresAt int64
}

func NewUDPDNSCache(ttl time.Duration, maxSize int) *UDPDNSCache {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &UDPDNSCache{
		entries: make(map[string]dnsCacheEntry, 128),
		ttl:     ttl,
		maxSize: maxSize,
	}
}

func (c *UDPDNSCache) ResolveAddrPort(ctx context.Context, addr net.Addr, fallback string) (netip.AddrPort, error) {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil && len(udp.IP) > 0 && udp.Port > 0 && udp.Port <= 65535 {
		if ip, ok := netip.AddrFromSlice(udp.IP); ok {
			return netip.AddrPortFrom(ip.Unmap(), uint16(udp.Port)), nil
		}
	}
	raw := fallback
	if addr != nil {
		raw = addr.String()
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return netip.AddrPort{}, errors.New("invalid UDP port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), uint16(portNum)), nil
	}
	now := coarseNowNano()
	if c != nil {
		c.mu.RLock()
		entry, ok := c.entries[host]
		c.mu.RUnlock()
		if ok && now < entry.expiresAt {
			return netip.AddrPortFrom(entry.addr, uint16(portNum)), nil
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	cancel()
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("no IP addresses resolved")
		}
		return netip.AddrPort{}, err
	}
	chosen := ips[0].Unmap()
	for _, candidate := range ips {
		if u := candidate.Unmap(); u.Is4() {
			chosen = u
			break
		}
	}
	if c != nil {
		c.mu.Lock()
		if len(c.entries) >= c.maxSize {
			clear(c.entries)
		}
		c.entries[host] = dnsCacheEntry{
			addr:      chosen,
			expiresAt: now + int64(c.ttl),
		}
		c.mu.Unlock()
	}
	return netip.AddrPortFrom(chosen, uint16(portNum)), nil
}

// ServeUDPFlow bridges one server-side OProto UDP flow to real network UDP sockets.
// When flow.HasPacketAddr() is true, it preserves true Full Cone NAT (NAT 1):
// one unbound IPv4 socket (plus lazy IPv6 socket) receives replies from any
// external host:port and forwards each packet's true source back to the client.
func ServeUDPFlow(ctx context.Context, flow PacketFlow, initialTarget string, idleTimeout time.Duration, dnsCache *UDPDNSCache) (upBytes, downBytes int64, err error) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultUDPIdleTimeout
	}
	if !flow.HasPacketAddr() {
		return serveConnectedUDP(ctx, flow, initialTarget, idleTimeout)
	}
	return serveFullConeUDP(ctx, flow, initialTarget, idleTimeout, dnsCache)
}

func serveFullConeUDP(ctx context.Context, flow PacketFlow, initialTarget string, idleTimeout time.Duration, dnsCache *UDPDNSCache) (upBytes, downBytes int64, err error) {
	var (
		sockMu   sync.Mutex
		sock4    *net.UDPConn
		sock6    *net.UDPConn
		closed   bool
		wg       sync.WaitGroup
		upCnt    atomic.Int64
		downCnt  atomic.Int64
		lastAct  atomic.Int64
	)
	lastAct.Store(coarseNowNano())

	if hs, ok := flow.(interface{ PacketConnHandshakeSuccess(net.PacketConn) error }); ok {
		if err := hs.PacketConnHandshakeSuccess(nil); err != nil {
			return 0, 0, err
		}
	}

	closeAll := func() {
		sockMu.Lock()
		if closed {
			sockMu.Unlock()
			return
		}
		closed = true
		s4, s6 := sock4, sock6
		sockMu.Unlock()
		_ = flow.Close()
		if s4 != nil {
			_ = s4.Close()
		}
		if s6 != nil {
			_ = s6.Close()
		}
	}

	readSocket := func(uc *net.UDPConn) {
		defer wg.Done()
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		raw := *bp
		// Stack-allocated UDPAddr reused in-place (encodePacketBody encodes synchronously).
		var srcAddr net.UDPAddr
		var ip4 [4]byte
		var ip16 [16]byte
		for {
			n, ap, rerr := uc.ReadFromUDPAddrPort(raw)
			if n > 0 {
				lastAct.Store(coarseNowNano())
				ip := ap.Addr().Unmap()
				if ip.Is4() {
					ip4 = ip.As4()
					srcAddr.IP = ip4[:]
				} else {
					ip16 = ip.As16()
					srcAddr.IP = ip16[:]
				}
				srcAddr.Port = int(ap.Port())
				srcAddr.Zone = ""
				if _, werr := flow.WriteTo(raw[:n], &srcAddr); werr != nil {
					closeAll()
					return
				}
				downCnt.Add(int64(n))
			}
			if rerr != nil {
				return
			}
		}
	}

	getSocket := func(isV6 bool) (*net.UDPConn, error) {
		sockMu.Lock()
		defer sockMu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		if isV6 {
			if sock6 != nil {
				return sock6, nil
			}
			uc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
			if err != nil {
				return nil, err
			}
			TuneUDPConn(uc, DefaultSocketBuffer)
			sock6 = uc
			wg.Add(1)
			go readSocket(uc)
			return uc, nil
		}
		if sock4 != nil {
			return sock4, nil
		}
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			return nil, err
		}
		TuneUDPConn(uc, DefaultSocketBuffer)
		sock4 = uc
		wg.Add(1)
		go readSocket(uc)
		return uc, nil
	}

	// Idle watchdog goroutine (zero per-packet deadline syscalls).
	watchCtx, watchCancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		interval := idleTimeout / 4
		if interval > 5*time.Second {
			interval = 5 * time.Second
		}
		if interval < 250*time.Millisecond {
			interval = 250 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				closeAll()
				return
			case <-ticker.C:
				if coarseNowNano()-lastAct.Load() >= int64(idleTimeout) {
					closeAll()
					return
				}
			}
		}
	}()

	allocBuf := func(size int) *buf.Buffer { return buf.NewSize(size) }
	for {
		pkts, addrs, rerr := flow.ReadPackets(udpBatchSize, allocBuf)
		if len(pkts) > 0 {
			lastAct.Store(coarseNowNano())
			for i, pkt := range pkts {
				dst, derr := dnsCache.ResolveAddrPort(ctx, addrs[i], initialTarget)
				if derr == nil && dst.IsValid() {
					if uc, serr := getSocket(dst.Addr().Is6()); serr == nil {
						if n, werr := uc.WriteToUDPAddrPort(pkt.Bytes(), dst); werr == nil {
							upCnt.Add(int64(n))
						}
					}
				}
				pkt.Release()
			}
		}
		if rerr != nil {
			break
		}
	}

	watchCancel()
	closeAll()
	wg.Wait()
	return upCnt.Load(), downCnt.Load(), nil
}

func serveConnectedUDP(ctx context.Context, flow PacketFlow, target string, idleTimeout time.Duration) (upBytes, downBytes int64, err error) {
	dialer := NewDialer(10 * time.Second)
	rawConn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		if hf, ok := flow.(interface{ HandshakeFailure(error) error }); ok {
			_ = hf.HandshakeFailure(err)
		}
		return 0, 0, err
	}
	defer rawConn.Close()
	if uc, ok := rawConn.(*net.UDPConn); ok {
		TuneUDPConn(uc, DefaultSocketBuffer)
	}
	if hs, ok := flow.(interface{ PacketConnHandshakeSuccess(net.PacketConn) error }); ok {
		if err := hs.PacketConnHandshakeSuccess(nil); err != nil {
			return 0, 0, err
		}
	}

	var (
		upCnt   atomic.Int64
		downCnt atomic.Int64
		lastAct atomic.Int64
		wg      sync.WaitGroup
	)
	lastAct.Store(coarseNowNano())

	watchCtx, watchCancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		interval := min(idleTimeout/4, 5*time.Second)
		if interval < 250*time.Millisecond {
			interval = 250 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				_ = flow.Close()
				_ = rawConn.Close()
				return
			case <-ticker.C:
				if coarseNowNano()-lastAct.Load() >= int64(idleTimeout) {
					_ = flow.Close()
					_ = rawConn.Close()
					return
				}
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		b := *bp
		for {
			n, rerr := rawConn.Read(b)
			if n > 0 {
				lastAct.Store(coarseNowNano())
				if _, werr := flow.WriteTo(b[:n], nil); werr != nil {
					break
				}
				downCnt.Add(int64(n))
			}
			if rerr != nil {
				break
			}
		}
		_ = flow.Close()
		_ = rawConn.Close()
	}()

	allocBuf := func(size int) *buf.Buffer { return buf.NewSize(size) }
	for {
		pkts, _, rerr := flow.ReadPackets(udpBatchSize, allocBuf)
		if len(pkts) > 0 {
			lastAct.Store(coarseNowNano())
			for _, pkt := range pkts {
				if n, werr := rawConn.Write(pkt.Bytes()); werr == nil {
					upCnt.Add(int64(n))
				}
				pkt.Release()
			}
		}
		if rerr != nil {
			break
		}
	}

	watchCancel()
	_ = flow.Close()
	_ = rawConn.Close()
	wg.Wait()
	return upCnt.Load(), downCnt.Load(), nil
}
