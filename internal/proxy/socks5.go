// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/obrdx/OProto/internal/relay"

	"github.com/sagernet/sing/common/buf"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess            = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepNotAllowed         = 0x02
	socks5RepHostUnreachable    = 0x04
	socks5RepCmdNotSupported    = 0x07
	socks5RepAddrNotSupported   = 0x08
)

var socks5UDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

func (s *MixedServer) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	// 1. Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != socks5Version || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	requireAuth := s.opts.Username != "" || s.opts.Password != ""
	chosen := byte(socks5AuthNoAccept)
	for _, m := range methods {
		if requireAuth && m == socks5AuthUserPass {
			chosen = socks5AuthUserPass
			break
		}
		if !requireAuth && m == socks5AuthNone {
			chosen = socks5AuthNone
			break
		}
	}
	if _, err := conn.Write([]byte{socks5Version, chosen}); err != nil || chosen == socks5AuthNoAccept {
		return
	}

	if chosen == socks5AuthUserPass {
		if !s.authenticateSOCKS5UserPass(conn, br) {
			return
		}
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != socks5Version {
		return
	}
	host, port, err := readSOCKS5Addr(br, req[3])
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5RepAddrNotSupported, netip.AddrPort{})
		return
	}

	// Clear handshake read deadline before entering data relay.
	_ = conn.SetReadDeadline(time.Time{})

	switch req[1] {
	case socks5CmdConnect:
		target := net.JoinHostPort(host, strconv.Itoa(int(port)))
		dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		remote, action, err := s.dialTCPTarget(dialCtx, "socks5-tcp", target)
		cancel()
		if err != nil {
			rep := byte(socks5RepHostUnreachable)
			if action == RouteBlock {
				rep = socks5RepNotAllowed
			}
			_ = writeSOCKS5Reply(conn, rep, netip.AddrPort{})
			return
		}
		defer remote.Close()
		if err := writeSOCKS5Reply(conn, socks5RepSuccess, netip.AddrPortFrom(netip.AddrFrom4([4]byte{}), 0)); err != nil {
			return
		}
		up, down := relay.Stream(ctx, unwrapBuffered(conn, br), remote)
		s.upBytes.Add(up)
		s.downBytes.Add(down)

	case socks5CmdUDPAssociate:
		if !s.opts.AllowUDP {
			_ = writeSOCKS5Reply(conn, socks5RepCmdNotSupported, netip.AddrPort{})
			return
		}
		s.handleSOCKS5UDPAssociate(ctx, conn, br, host, port)

	default:
		_ = writeSOCKS5Reply(conn, socks5RepCmdNotSupported, netip.AddrPort{})
	}
}

func (s *MixedServer) authenticateSOCKS5UserPass(conn net.Conn, br *bufio.Reader) bool {
	var verLen [2]byte
	if _, err := io.ReadFull(br, verLen[:]); err != nil || verLen[0] != 0x01 {
		return false
	}
	user := make([]byte, verLen[1])
	if _, err := io.ReadFull(br, user); err != nil {
		return false
	}
	passLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	pass := make([]byte, passLen)
	if _, err := io.ReadFull(br, pass); err != nil {
		return false
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(s.opts.Username)) == 1
	okPass := subtle.ConstantTimeCompare(pass, []byte(s.opts.Password)) == 1
	if !okUser || !okPass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err = conn.Write([]byte{0x01, 0x00})
	return err == nil
}

// handleSOCKS5UDPAssociate implements RFC 1928 UDP ASSOCIATE backed by a single
// Full Cone (PacketAddr) OProto UDP session — preserving Endpoint-Independent
// Mapping & Endpoint-Independent Filtering (NAT 1) for the local SOCKS5 client.
func (s *MixedServer) handleSOCKS5UDPAssociate(ctx context.Context, ctrlConn net.Conn, br *bufio.Reader, reqHost string, reqPort uint16) {
	bindIP := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if ta, ok := ctrlConn.LocalAddr().(*net.TCPAddr); ok && ta != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			bindIP = ip.Unmap()
		}
	}
	network := "udp4"
	if bindIP.Is6() {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP.AsSlice(), Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(ctrlConn, socks5RepGeneralFailure, netip.AddrPort{})
		return
	}
	defer udpConn.Close()
	relay.TuneUDPConn(udpConn, relay.DefaultSocketBuffer)

	boundAddr := udpConn.LocalAddr().(*net.UDPAddr)
	boundIP, _ := netip.AddrFromSlice(boundAddr.IP)
	boundAP := netip.AddrPortFrom(boundIP.Unmap(), uint16(boundAddr.Port))
	if err := writeSOCKS5Reply(ctrlConn, socks5RepSuccess, boundAP); err != nil {
		return
	}

	assocCtx, assocCancel := context.WithCancel(ctx)
	defer assocCancel()

	// Tear down the UDP association as soon as the TCP control connection closes.
	var ctrlWG sync.WaitGroup
	ctrlWG.Add(1)
	go func() {
		defer ctrlWG.Done()
		var drain [32]byte
		for {
			if _, err := br.Read(drain[:]); err != nil {
				assocCancel()
				_ = udpConn.Close()
				return
			}
		}
	}()

	// Optional client address constraint from RFC 1928 request (if non-zero).
	var expectedClientIP netip.Addr
	if ip, err := netip.ParseAddr(reqHost); err == nil {
		u := ip.Unmap()
		if !u.IsUnspecified() {
			expectedClientIP = u
		}
	}

	var (
		clientAP    atomic.Value // stores netip.AddrPort
		flowMu      sync.Mutex
		flow        relay.PacketFlow
		directSock4 *net.UDPConn
		directSock6 *net.UDPConn
		lastActive  atomic.Int64
		wg          sync.WaitGroup
	)
	lastActive.Store(time.Now().UnixNano())

	closeDirectSockets := func() {
		flowMu.Lock()
		d4, d6 := directSock4, directSock6
		directSock4, directSock6 = nil, nil
		flowMu.Unlock()
		if d4 != nil {
			_ = d4.Close()
		}
		if d6 != nil {
			_ = d6.Close()
		}
	}

	getDirectSocket := func(isV6 bool) (*net.UDPConn, error) {
		flowMu.Lock()
		defer flowMu.Unlock()
		if assocCtx.Err() != nil {
			return nil, net.ErrClosed
		}
		if isV6 {
			if directSock6 != nil {
				return directSock6, nil
			}
			uc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
			if err != nil {
				return nil, err
			}
			relay.TuneUDPConn(uc, relay.DefaultSocketBuffer)
			directSock6 = uc
			s.directConn.Add(1)
			wg.Add(1)
			go func(sock *net.UDPConn) {
				defer wg.Done()
				inBP := socks5UDPBufPool.Get().(*[]byte)
				defer socks5UDPBufPool.Put(inBP)
				outBP := socks5UDPBufPool.Get().(*[]byte)
				defer socks5UDPBufPool.Put(outBP)
				inBuf, outBuf := *inBP, *outBP
				for {
					rn, fromAP, rerr := sock.ReadFromUDPAddrPort(inBuf)
					if rn > 0 {
						lastActive.Store(time.Now().UnixNano())
						if peer, _ := clientAP.Load().(netip.AddrPort); peer.IsValid() {
							srcAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(fromAP.Addr().Unmap(), fromAP.Port()))
							if wireLen, ok := encodeSOCKS5UDPPacket(outBuf, srcAddr, inBuf[:rn]); ok {
								_, _ = udpConn.WriteToUDPAddrPort(outBuf[:wireLen], peer)
								s.downBytes.Add(int64(rn))
							}
						}
					}
					if rerr != nil {
						return
					}
				}
			}(uc)
			return uc, nil
		}
		if directSock4 != nil {
			return directSock4, nil
		}
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			return nil, err
		}
		relay.TuneUDPConn(uc, relay.DefaultSocketBuffer)
		directSock4 = uc
		s.directConn.Add(1)
		wg.Add(1)
		go func(sock *net.UDPConn) {
			defer wg.Done()
			inBP := socks5UDPBufPool.Get().(*[]byte)
			defer socks5UDPBufPool.Put(inBP)
			outBP := socks5UDPBufPool.Get().(*[]byte)
			defer socks5UDPBufPool.Put(outBP)
			inBuf, outBuf := *inBP, *outBP
			for {
				rn, fromAP, rerr := sock.ReadFromUDPAddrPort(inBuf)
				if rn > 0 {
					lastActive.Store(time.Now().UnixNano())
					if peer, _ := clientAP.Load().(netip.AddrPort); peer.IsValid() {
						srcAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(fromAP.Addr().Unmap(), fromAP.Port()))
						if wireLen, ok := encodeSOCKS5UDPPacket(outBuf, srcAddr, inBuf[:rn]); ok {
							_, _ = udpConn.WriteToUDPAddrPort(outBuf[:wireLen], peer)
							s.downBytes.Add(int64(rn))
						}
					}
				}
				if rerr != nil {
					return
				}
			}
		}(uc)
		return uc, nil
	}

	// Idle watchdog (zero per-packet deadline syscalls).
	wg.Add(1)
	go func() {
		defer wg.Done()
		interval := min(s.opts.UDPIdleTimeout/4, 5*time.Second)
		if interval < 250*time.Millisecond {
			interval = 250 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-assocCtx.Done():
				_ = udpConn.Close()
				flowMu.Lock()
				f := flow
				flowMu.Unlock()
				if f != nil {
					_ = f.Close()
				}
				closeDirectSockets()
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, lastActive.Load())) >= s.opts.UDPIdleTimeout {
					assocCancel()
					_ = udpConn.Close()
					return
				}
			}
		}
	}()

	bp := socks5UDPBufPool.Get().(*[]byte)
	defer socks5UDPBufPool.Put(bp)
	raw := *bp

	// Stack-reused UDPAddr for zero-alloc WriteTo when destination is an IP literal.
	var dstUDPAddr net.UDPAddr
	var ip4 [4]byte
	var ip16 [16]byte

	for {
		n, srcAP, rerr := udpConn.ReadFromUDPAddrPort(raw)
		if rerr != nil {
			break
		}
		srcAP = netip.AddrPortFrom(srcAP.Addr().Unmap(), srcAP.Port())
		if expectedClientIP.IsValid() && srcAP.Addr() != expectedClientIP {
			continue
		}
		if reqPort != 0 && srcAP.Port() != reqPort {
			continue
		}
		// RFC 1928 UDP datagram: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2) DATA
		dstAddr, dstText, payload, ok := parseSOCKS5UDPPacket(raw[:n], &dstUDPAddr, &ip4, &ip16)
		if !ok {
			continue
		}
		lastActive.Store(time.Now().UnixNano())
		if cur, ok := clientAP.Load().(netip.AddrPort); !ok || cur != srcAP {
			clientAP.Store(srcAP)
		}

		action := s.opts.Router.Match(dstText)
		if action == RouteBlock {
			s.blockedConn.Add(1)
			continue
		}
		if action == RouteDirect {
			resolved, rerr := s.udpDNS.ResolveAddrPort(assocCtx, dstAddr, dstText)
			if rerr != nil || !resolved.IsValid() {
				continue
			}
			ds, serr := getDirectSocket(resolved.Addr().Is6())
			if serr != nil {
				continue
			}
			if _, werr := ds.WriteToUDPAddrPort(payload, resolved); werr == nil {
				s.upBytes.Add(int64(len(payload)))
			}
			continue
		}

		flowMu.Lock()
		f := flow
		flowMu.Unlock()
		if f == nil {
			if s.opts.OnConnect != nil {
				s.opts.OnConnect("socks5-udp", dstText)
			}
			s.proxyConn.Add(1)
			openCtx, openCancel := context.WithTimeout(assocCtx, 10*time.Second)
			opened, oerr := s.dialer.OpenPacket(openCtx, dstText, true)
			openCancel()
			if oerr != nil {
				continue
			}
			flowMu.Lock()
			if assocCtx.Err() != nil {
				flowMu.Unlock()
				_ = opened.Close()
				break
			}
			flow = opened
			f = opened
			flowMu.Unlock()

			wg.Add(1)
			go func(pf relay.PacketFlow) {
				defer wg.Done()
				outBP := socks5UDPBufPool.Get().(*[]byte)
				defer socks5UDPBufPool.Put(outBP)
				outBuf := *outBP
				allocBuf := func(size int) *buf.Buffer { return buf.NewSize(size) }
				for {
					pkts, addrs, perr := pf.ReadPackets(32, allocBuf)
					if len(pkts) > 0 {
						lastActive.Store(time.Now().UnixNano())
						peer, _ := clientAP.Load().(netip.AddrPort)
						for i, pkt := range pkts {
							if peer.IsValid() {
								if wireLen, ok := encodeSOCKS5UDPPacket(outBuf, addrs[i], pkt.Bytes()); ok {
									_, _ = udpConn.WriteToUDPAddrPort(outBuf[:wireLen], peer)
									s.downBytes.Add(int64(pkt.Len()))
								}
							}
							pkt.Release()
						}
					}
					if perr != nil {
						assocCancel()
						_ = udpConn.Close()
						return
					}
				}
			}(f)
		}

		if _, werr := f.WriteTo(payload, dstAddr); werr != nil {
			assocCancel()
			break
		}
		s.upBytes.Add(int64(len(payload)))
	}

	assocCancel()
	_ = ctrlConn.Close()
	_ = udpConn.Close()
	flowMu.Lock()
	if flow != nil {
		_ = flow.Close()
	}
	flowMu.Unlock()
	closeDirectSockets()
	wg.Wait()
	ctrlWG.Wait()
}

func readSOCKS5Addr(r *bufio.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case socks5AtypIPv4:
		var raw [6]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return "", 0, err
		}
		addr := netip.AddrFrom4([4]byte(raw[:4]))
		return addr.String(), binary.BigEndian.Uint16(raw[4:6]), nil
	case socks5AtypIPv6:
		var raw [18]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return "", 0, err
		}
		addr := netip.AddrFrom16([16]byte(raw[:16]))
		return addr.String(), binary.BigEndian.Uint16(raw[16:18]), nil
	case socks5AtypDomain:
		n, err := r.ReadByte()
		if err != nil || n == 0 {
			return "", 0, errors.New("invalid SOCKS5 domain length")
		}
		raw := make([]byte, int(n)+2)
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, err
		}
		return string(raw[:n]), binary.BigEndian.Uint16(raw[n:]), nil
	default:
		return "", 0, errors.New("unsupported SOCKS5 address type")
	}
}

func writeSOCKS5Reply(w io.Writer, rep byte, bind netip.AddrPort) error {
	var resp [22]byte
	resp[0] = socks5Version
	resp[1] = rep
	resp[2] = 0x00
	if !bind.IsValid() || bind.Addr().Is4() {
		resp[3] = socks5AtypIPv4
		if bind.IsValid() {
			a4 := bind.Addr().As4()
			copy(resp[4:8], a4[:])
			binary.BigEndian.PutUint16(resp[8:10], bind.Port())
		}
		_, err := w.Write(resp[:10])
		return err
	}
	resp[3] = socks5AtypIPv6
	a16 := bind.Addr().As16()
	copy(resp[4:20], a16[:])
	binary.BigEndian.PutUint16(resp[20:22], bind.Port())
	_, err := w.Write(resp[:22])
	return err
}

func parseSOCKS5UDPPacket(raw []byte, dstUDP *net.UDPAddr, ip4 *[4]byte, ip16 *[16]byte) (net.Addr, string, []byte, bool) {
	if len(raw) < 10 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
		// Fragmented SOCKS5 UDP (FRAG != 0) is dropped per RFC 1928.
		return nil, "", nil, false
	}
	switch raw[3] {
	case socks5AtypIPv4:
		if len(raw) < 10 {
			return nil, "", nil, false
		}
		copy(ip4[:], raw[4:8])
		port := binary.BigEndian.Uint16(raw[8:10])
		if port == 0 {
			return nil, "", nil, false
		}
		dstUDP.IP = ip4[:]
		dstUDP.Port = int(port)
		dstUDP.Zone = ""
		ap := netip.AddrPortFrom(netip.AddrFrom4(*ip4), port)
		return dstUDP, ap.String(), raw[10:], true
	case socks5AtypIPv6:
		if len(raw) < 22 {
			return nil, "", nil, false
		}
		copy(ip16[:], raw[4:20])
		port := binary.BigEndian.Uint16(raw[20:22])
		if port == 0 {
			return nil, "", nil, false
		}
		dstUDP.IP = ip16[:]
		dstUDP.Port = int(port)
		dstUDP.Zone = ""
		ap := netip.AddrPortFrom(netip.AddrFrom16(*ip16), port)
		return dstUDP, ap.String(), raw[22:], true
	case socks5AtypDomain:
		if len(raw) < 7 {
			return nil, "", nil, false
		}
		dlen := int(raw[4])
		if dlen == 0 || len(raw) < 5+dlen+2 {
			return nil, "", nil, false
		}
		port := binary.BigEndian.Uint16(raw[5+dlen : 7+dlen])
		if port == 0 {
			return nil, "", nil, false
		}
		target := net.JoinHostPort(string(raw[5:5+dlen]), strconv.Itoa(int(port)))
		return rawTargetAddr(target), target, raw[7+dlen:], true
	default:
		return nil, "", nil, false
	}
}

func encodeSOCKS5UDPPacket(dst []byte, src net.Addr, payload []byte) (int, bool) {
	if src == nil {
		return 0, false
	}
	var ap netip.AddrPort
	if udp, ok := src.(*net.UDPAddr); ok && udp != nil && len(udp.IP) > 0 && udp.Port > 0 && udp.Port <= 65535 {
		if ip, ok := netip.AddrFromSlice(udp.IP); ok {
			ap = netip.AddrPortFrom(ip.Unmap(), uint16(udp.Port))
		}
	}
	if !ap.IsValid() {
		if parsed, err := netip.ParseAddrPort(src.String()); err == nil {
			ap = netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port())
		}
	}
	if ap.IsValid() {
		if ap.Addr().Is4() {
			need := 10 + len(payload)
			if need > len(dst) {
				return 0, false
			}
			dst[0], dst[1], dst[2], dst[3] = 0, 0, 0, socks5AtypIPv4
			a4 := ap.Addr().As4()
			copy(dst[4:8], a4[:])
			binary.BigEndian.PutUint16(dst[8:10], ap.Port())
			copy(dst[10:], payload)
			return need, true
		}
		need := 22 + len(payload)
		if need > len(dst) {
			return 0, false
		}
		dst[0], dst[1], dst[2], dst[3] = 0, 0, 0, socks5AtypIPv6
		a16 := ap.Addr().As16()
		copy(dst[4:20], a16[:])
		binary.BigEndian.PutUint16(dst[20:22], ap.Port())
		copy(dst[22:], payload)
		return need, true
	}
	host, portStr, err := net.SplitHostPort(src.String())
	if err != nil || len(host) == 0 || len(host) > 255 {
		return 0, false
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return 0, false
	}
	need := 7 + len(host) + len(payload)
	if need > len(dst) {
		return 0, false
	}
	dst[0], dst[1], dst[2], dst[3] = 0, 0, 0, socks5AtypDomain
	dst[4] = byte(len(host))
	copy(dst[5:5+len(host)], host)
	binary.BigEndian.PutUint16(dst[5+len(host):7+len(host)], uint16(portNum))
	copy(dst[7+len(host):], payload)
	return need, true
}
