// SPDX-License-Identifier: GPL-3.0-or-later

package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/obrdx/OProto/internal/proxy"
	"github.com/obrdx/OProto/internal/relay"
	"github.com/obrdx/OProto/pkg/oproto"
)

type testClientDialer struct {
	tcp   *oproto.TCPClient
	route uint64
	grant uint64
}

func (d *testClientDialer) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	canonical, err := oproto.CanonicalTarget(target)
	if err != nil {
		return nil, err
	}
	return d.tcp.Open(ctx, oproto.Request{Route: d.route, Grant: d.grant, HopLimit: 8, Target: canonical})
}

func (d *testClientDialer) OpenPacket(ctx context.Context, target string, packetAddr bool) (relay.PacketFlow, error) {
	canonical, err := oproto.CanonicalTarget(target)
	if err != nil {
		return nil, err
	}
	return d.tcp.OpenPacket(ctx, oproto.Request{Route: d.route, Grant: d.grant, HopLimit: 8, Target: canonical, PacketAddr: packetAddr})
}

func newTestDemoPair(t testing.TB, nativeUDP bool) (proxyAddr string, dialer *testClientDialer, store *oproto.TCPPeerStore, cleanup func()) {
	t.Helper()
	var p oproto.PSKCredential
	_, _ = rand.Read(p.Handle[:])
	_, _ = rand.Read(p.Key[:])
	_, _ = rand.Read(p.ClientID[:])
	_, _ = rand.Read(p.ServerID[:])
	p.Route, p.Grant = 7, 11
	cred := oproto.EncodePSKCredential(p)

	peers, err := oproto.ParseTCPPeers([]oproto.TCPPeerConfig{{
		Credential:   cred,
		Targets:      []string{"*:*"},
		AllowPrivate: true,
		RouteTag:     "e2e-user",
	}})
	if err != nil {
		t.Fatal(err)
	}
	store = oproto.NewTCPPeerStore(peers)

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hub *oproto.NativeUDPHub
	var srvUDP net.PacketConn
	if nativeUDP {
		srvUDP, err = net.ListenPacket("udp4", srvLn.Addr().String())
		if err != nil {
			_ = srvLn.Close()
			t.Fatal(err)
		}
		relay.TuneUDPConn(srvUDP, relay.DefaultSocketBuffer)
		hub = oproto.NewNativeUDPHub(srvUDP)
	}

	ctx, cancel := context.WithCancel(context.Background())
	dnsCache := relay.NewUDPDNSCache(30*time.Second, 1024)
	netDialer := relay.NewDialer(5 * time.Second)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = oproto.ServeTCPWithOptions(ctx, srvLn, nil, func(flowCtx context.Context, flow *oproto.TCPFlow, r oproto.Request) {
			defer flow.Close()
			if flow.IsDatagram() {
				_, _, _ = relay.ServeUDPFlow(flowCtx, flow, r.Target, 15*time.Second, dnsCache)
				return
			}
			target, derr := netDialer.DialContext(flowCtx, "tcp", r.Target)
			if derr != nil {
				_ = flow.HandshakeFailure(derr)
				return
			}
			defer target.Close()
			if flow.ConnHandshakeSuccess(target) == nil {
				relay.Stream(flowCtx, flow, target)
			}
		}, oproto.TCPServerOptions{PeerStore: store, Hub: hub})
	}()

	var nativeOpts []oproto.NativeUDPOptions
	if nativeUDP {
		nativeOpts = append(nativeOpts, oproto.NativeUDPOptions{
			Dial: func(dctx context.Context) (net.Conn, error) {
				return netDialer.DialContext(dctx, "udp4", srvLn.Addr().String())
			},
			Required: false,
		})
	}
	tc := oproto.NewTCPClient(ctx, p, false, func(dctx context.Context) (net.Conn, error) {
		c, derr := netDialer.DialContext(dctx, "tcp", srvLn.Addr().String())
		if derr == nil {
			relay.TuneTCPConn(c, relay.DefaultSocketBuffer)
		}
		return c, derr
	}, nativeOpts...)
	tc.SetMaxLinks(8)
	tc.Start()

	dialer = &testClientDialer{tcp: tc, route: p.Route, grant: p.Grant}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	mixed := proxy.NewMixedServer(dialer, proxy.MixedOptions{
		AllowUDP:       true,
		UDPIdleTimeout: 15 * time.Second,
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = mixed.Serve(ctx, proxyLn)
	}()

	cleanup = func() {
		cancel()
		_ = tc.Close()
		_ = proxyLn.Close()
		_ = srvLn.Close()
		if hub != nil {
			_ = hub.Close()
		}
		if srvUDP != nil {
			_ = srvUDP.Close()
		}
		wg.Wait()
	}
	return proxyLn.Addr().String(), dialer, store, cleanup
}

func TestDemoEndToEndSOCKS5TCPHTTPConnectAndPlainHTTP(t *testing.T) {
	proxyAddr, _, _, cleanup := newTestDemoPair(t, false)
	defer cleanup()

	// Target echo TCP server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Target HTTP server
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello-oproto:%s", r.URL.Path)
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// 1. SOCKS5 CONNECT -> TCP echo (512 KiB payload)
	t.Run("SOCKS5_TCP", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
			t.Fatalf("socks5 greet = %v err=%v", greet, err)
		}
		ap := netip.MustParseAddrPort(echoLn.Addr().String())
		a4 := ap.Addr().As4()
		req := []byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(ap.Port() >> 8), byte(ap.Port())}
		_, _ = conn.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("socks5 connect reply = %v err=%v", rep, err)
		}

		want := make([]byte, 512<<10)
		_, _ = rand.Read(want)
		go func() { _, _ = conn.Write(want) }()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("socks5 readback: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("socks5 echo payload mismatch")
		}
	})

	// 2. HTTP CONNECT -> TCP echo
	t.Run("HTTP_CONNECT", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoLn.Addr(), echoLn.Addr())
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("HTTP CONNECT failed: resp=%v err=%v", resp, err)
		}
		msg := []byte("oproto-http-connect-ok")
		_, _ = conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("HTTP CONNECT echo = %q err=%v", got, err)
		}
	})

	// 3. Plain HTTP forward proxy
	t.Run("HTTP_Plain", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(conn, "GET http://%s/ping HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", httpLn.Addr(), httpLn.Addr())
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "hello-oproto:/ping" {
			t.Fatalf("plain HTTP status=%d body=%q", resp.StatusCode, body)
		}
	})
}

func TestDemoEndToEndSOCKS5FullConeNAT1(t *testing.T) {
	for _, nativeUDP := range []bool{true, false} {
		name := "UoT"
		if nativeUDP {
			name = "NativeUDP"
		}
		t.Run(name, func(t *testing.T) {
			proxyAddr, _, _, cleanup := newTestDemoPair(t, nativeUDP)
			defer cleanup()

			// Three distinct UDP peers (A, B, C) simulating STUN Full Cone NAT verification.
			srvA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer srvA.Close()
			srvB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer srvB.Close()
			srvC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer srvC.Close()

			seenByA := make(chan netip.AddrPort, 1)
			go func() {
				var buf [128]byte
				n, from, err := srvA.ReadFromUDPAddrPort(buf[:])
				if err == nil && n > 0 {
					seenByA <- from
					_, _ = srvA.WriteToUDPAddrPort([]byte("from-A:"+from.String()), from)
				}
			}()
			seenByB := make(chan netip.AddrPort, 1)
			go func() {
				var buf [128]byte
				n, from, err := srvB.ReadFromUDPAddrPort(buf[:])
				if err == nil && n > 0 {
					seenByB <- from
					_, _ = srvB.WriteToUDPAddrPort([]byte("from-B:"+from.String()), from)
				}
			}()

			// Establish SOCKS5 UDP ASSOCIATE on proxyAddr.
			ctrl, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ctrl.Close()
			_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
			var greet [2]byte
			if _, err := io.ReadFull(ctrl, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
				t.Fatalf("socks5 greet: %v %v", greet, err)
			}
			// CMD=0x03 (UDP ASSOCIATE) with 0.0.0.0:0
			_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			var rep [10]byte
			if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 || rep[3] != 0x01 {
				t.Fatalf("socks5 udp associate reply: %v %v", rep, err)
			}
			relayAP := netip.AddrPortFrom(netip.AddrFrom4([4]byte(rep[4:8])), binary.BigEndian.Uint16(rep[8:10]))

			cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer cliUDP.Close()

			sendSOCKS5UDP := func(dst *net.UDPAddr, payload []byte) {
				t.Helper()
				ip4 := dst.IP.To4()
				pkt := make([]byte, 10+len(payload))
				pkt[3] = 0x01
				copy(pkt[4:8], ip4)
				binary.BigEndian.PutUint16(pkt[8:10], uint16(dst.Port))
				copy(pkt[10:], payload)
				if _, err := cliUDP.WriteToUDPAddrPort(pkt, relayAP); err != nil {
					t.Fatal(err)
				}
			}
			recvSOCKS5UDP := func() (netip.AddrPort, string) {
				t.Helper()
				_ = cliUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
				var raw [2048]byte
				n, _, err := cliUDP.ReadFromUDPAddrPort(raw[:])
				if err != nil {
					t.Fatalf("read socks5 udp reply: %v", err)
				}
				if n < 10 || raw[3] != 0x01 {
					t.Fatalf("unexpected socks5 udp packet len=%d atyp=%d", n, raw[3])
				}
				src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[4:8])), binary.BigEndian.Uint16(raw[8:10]))
				return src, string(raw[10:n])
			}

			// Step 1: Send to A and verify reply + source address preservation.
			sendSOCKS5UDP(srvA.LocalAddr().(*net.UDPAddr), []byte("hello-A"))
			src1, msg1 := recvSOCKS5UDP()
			mappedA := <-seenByA
			wantA := netip.MustParseAddrPort(srvA.LocalAddr().String())
			if src1 != wantA || msg1 != "from-A:"+mappedA.String() {
				t.Fatalf("reply A mismatch: src=%v want=%v msg=%q", src1, wantA, msg1)
			}

			// Step 2: Send to B over SAME SOCKS5 UDP association -> EIM check (mappedA == mappedB).
			sendSOCKS5UDP(srvB.LocalAddr().(*net.UDPAddr), []byte("hello-B"))
			src2, msg2 := recvSOCKS5UDP()
			mappedB := <-seenByB
			wantB := netip.MustParseAddrPort(srvB.LocalAddr().String())
			if src2 != wantB || msg2 != "from-B:"+mappedB.String() {
				t.Fatalf("reply B mismatch: src=%v want=%v msg=%q", src2, wantB, msg2)
			}
			if mappedA != mappedB {
				t.Fatalf("EIM violated (not Full Cone): mappedA=%v mappedB=%v", mappedA, mappedB)
			}

			// Step 3: Unsolicited packet from Server C (never contacted!) -> EIF check (Full Cone NAT 1!).
			if _, err := srvC.WriteToUDPAddrPort([]byte("unsolicited-from-C"), mappedA); err != nil {
				t.Fatal(err)
			}
			src3, msg3 := recvSOCKS5UDP()
			wantC := netip.MustParseAddrPort(srvC.LocalAddr().String())
			if src3 != wantC || msg3 != "unsolicited-from-C" {
				t.Fatalf("EIF violated (not Full Cone NAT 1): src=%v want=%v msg=%q", src3, wantC, msg3)
			}
		})
	}
}

func BenchmarkDemoZeroCopyTCPRelay(b *testing.B) {
	proxyAddr, _, _, cleanup := newTestDemoPair(b, false)
	defer cleanup()

	// High-speed sink TCP server (reads and discards to measure pure simplex throughput).
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer sinkLn.Close()
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				relay.TuneTCPConn(conn, relay.DefaultSocketBuffer)
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	// Open a SOCKS5 CONNECT tunnel once and stream 1 MiB per iteration.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	relay.TuneTCPConn(conn, relay.DefaultSocketBuffer)
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		b.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(sinkLn.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	ip4 := net.ParseIP(host).To4()
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(portNum >> 8), byte(portNum)})
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		b.Fatalf("connect failed: %v %v", rep, err)
	}

	const chunkBytes = 1 << 20 // 1 MiB per b.N
	payload := make([]byte, 64<<10)
	b.SetBytes(chunkBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rem := chunkBytes
		for rem > 0 {
			n, err := conn.Write(payload)
			if err != nil {
				b.Fatal(err)
			}
			rem -= n
		}
	}
	b.StopTimer()
}

func BenchmarkDemoFullConeUDPRelay(b *testing.B) {
	_, dialer, _, cleanup := newTestDemoPair(b, true)
	defer cleanup()

	echoUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer echoUDP.Close()
	relay.TuneUDPConn(echoUDP, relay.DefaultSocketBuffer)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echoUDP.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	flow, err := dialer.OpenPacket(context.Background(), echoUDP.LocalAddr().String(), true)
	if err != nil {
		b.Fatal(err)
	}
	defer flow.Close()

	dst := echoUDP.LocalAddr().(*net.UDPAddr)
	pkt := make([]byte, 1024)
	recv := make([]byte, 2048)
	// Warm up native UDP channel negotiation.
	for i := 0; i < 4; i++ {
		_, _ = flow.WriteTo(pkt, dst)
		_, _, _ = flow.ReadFrom(recv)
	}

	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := flow.WriteTo(pkt, dst); err != nil {
			b.Fatal(err)
		}
		if _, _, err := flow.ReadFrom(recv); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
