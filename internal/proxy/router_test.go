// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/obrdx/OProto/internal/relay"
)

func TestRouterPriorityAndPrivateBypass(t *testing.T) {
	r, err := NewRouter(&RoutingConfig{
		BypassPrivate: true,
		Direct:        []string{"*.cn:*", "example.org:443"},
		Block:         []string{"ads.example.org:*", "192.168.1.99:80"},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	cases := []struct {
		target string
		want   RouteAction
	}{
		{"ads.example.org:443", RouteBlock},  // block beats direct
		{"192.168.1.99:80", RouteBlock},      // block beats bypass_private
		{"192.168.1.10:80", RouteDirect},     // private IPv4
		{"127.0.0.1:8080", RouteDirect},      // loopback IPv4
		{"[::1]:8080", RouteDirect},          // loopback IPv6
		{"100.64.0.1:443", RouteDirect},      // CGNAT
		{"printer.local:631", RouteDirect},   // .local hostname
		{"foo.bar.cn:443", RouteDirect},      // direct wildcard domain
		{"example.org:443", RouteDirect},     // exact direct domain:port
		{"example.org:80", RouteProxy},       // unmatched port -> proxy
		{"1.1.1.1:443", RouteProxy},          // public IP -> proxy
		{"cloudflare.com:443", RouteProxy},   // public domain -> proxy
	}
	for _, tc := range cases {
		if got := r.Match(tc.target); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

type failingDialer struct {
	streamCalls atomic.Int32
}

func (d *failingDialer) OpenStream(context.Context, string) (net.Conn, error) {
	d.streamCalls.Add(1)
	return nil, errors.New("proxy dialer should not be invoked")
}

func (d *failingDialer) OpenPacket(context.Context, string, bool) (relay.PacketFlow, error) {
	return nil, errors.New("proxy dialer should not be invoked")
}

func TestMixedServerDirectAndBlockRoutingAndSOCKS5OnlyMode(t *testing.T) {
	// Local direct HTTP backend.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-ok")
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	router, err := NewRouter(&RoutingConfig{
		BypassPrivate: true,
		Block:         []string{"blocked.test:*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fd := &failingDialer{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := NewMixedServer(fd, MixedOptions{
		Protocol: ProtocolMixed,
		Router:   router,
		AllowUDP: true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	// 1. Direct plain HTTP request to 127.0.0.1 should bypass OProto dialer.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET http://%s/hello HTTP/1.1\r\nHost: %s\r\n\r\n", httpLn.Addr(), httpLn.Addr())
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("direct HTTP failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "direct-ok" {
		t.Fatalf("direct HTTP status=%d body=%q", resp.StatusCode, body)
	}
	if fd.streamCalls.Load() != 0 {
		t.Fatalf("expected 0 proxy dial calls, got %d", fd.streamCalls.Load())
	}

	// 2. Blocked HTTP CONNECT returns 403 Forbidden.
	bconn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer bconn.Close()
	_, _ = io.WriteString(bconn, "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
	bresp, err := http.ReadResponse(bufio.NewReader(bconn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("blocked CONNECT read: %v", err)
	}
	if bresp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked CONNECT status = %d, want 403", bresp.StatusCode)
	}

	// 3. Pure SOCKS5 mode rejects HTTP CONNECT while accepting SOCKS5 direct.
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s5Ln.Close()
	s5Srv := NewMixedServer(fd, MixedOptions{
		Protocol: ProtocolSOCKS5,
		Router:   router,
	})
	go func() { _ = s5Srv.Serve(ctx, s5Ln) }()

	// HTTP request to pure SOCKS5 listener must be closed without response.
	hconn, err := net.DialTimeout("tcp", s5Ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(hconn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	var one [1]byte
	if n, rerr := hconn.Read(one[:]); n > 0 || rerr == nil {
		t.Fatalf("expected pure SOCKS5 listener to reject HTTP, got n=%d err=%v", n, rerr)
	}
	_ = hconn.Close()

	// SOCKS5 CONNECT to direct loopback target succeeds.
	sc, err := net.DialTimeout("tcp", s5Ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(sc, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("socks5 greet: %v %v", greet, err)
	}
	ap := netip.MustParseAddrPort(httpLn.Addr().String())
	a4 := ap.Addr().As4()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(ap.Port() >> 8), byte(ap.Port())})
	var rep [10]byte
	if _, err := io.ReadFull(sc, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect reply = %v err=%v", rep, err)
	}
	stats := srv.Stats()
	if stats.DirectConnections == 0 || stats.BlockedConnections == 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}
