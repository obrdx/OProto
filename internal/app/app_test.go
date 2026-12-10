// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/obrdx/OProto/pkg/oproto"
	"github.com/obrdx/OProto/internal/proxy"
	"github.com/obrdx/OProto/internal/relay"
	"github.com/obrdx/OProto/internal/sysproxy"
)

func TestKeygenAndConfigValidationTCPAndDualAuto(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		dir := t.TempDir()
		if err := RunKeygen([]string{"-server", "127.0.0.1:9443", "-out-dir", dir}); err != nil {
			t.Fatalf("RunKeygen TCP: %v", err)
		}
		if err := RunServer([]string{"-c", filepath.Join(dir, "server.json"), "-check"}); err != nil {
			t.Fatalf("RunServer -check TCP: %v", err)
		}
		if err := RunClient([]string{"-c", filepath.Join(dir, "client.json"), "-check"}); err != nil {
			t.Fatalf("RunClient -check TCP: %v", err)
		}
		cfg, err := LoadClientConfig(filepath.Join(dir, "client.json"))
		if err != nil {
			t.Fatalf("LoadClientConfig: %v", err)
		}
		if !cfg.systemProxyEnabled() {
			t.Fatal("expected generated client.json to enable system_proxy by default")
		}
	})

	t.Run("DualAutoMTLS", func(t *testing.T) {
		dir := t.TempDir()
		if err := RunKeygen([]string{"-server", "127.0.0.1:9443", "-out-dir", dir, "-mtls"}); err != nil {
			t.Fatalf("RunKeygen mTLS: %v", err)
		}
		if err := RunServer([]string{"-c", filepath.Join(dir, "server.json"), "-check"}); err != nil {
			t.Fatalf("RunServer -check auto: %v", err)
		}
		if err := RunClient([]string{"-c", filepath.Join(dir, "client.json"), "-check"}); err != nil {
			t.Fatalf("RunClient -check auto: %v", err)
		}
	})
}

func TestResolveEffectiveSysProxyMode(t *testing.T) {
	cases := []struct {
		proxyMode proxy.Protocol
		reqMode   sysproxy.Mode
		want      sysproxy.Mode
	}{
		{proxy.ProtocolMixed, sysproxy.ModeAuto, sysproxy.ModeAuto},
		{proxy.ProtocolSOCKS5, sysproxy.ModeAuto, sysproxy.ModeSOCKS5},
		{proxy.ProtocolHTTP, sysproxy.ModeAuto, sysproxy.ModeHTTP},
		{proxy.ProtocolMixed, sysproxy.ModeSOCKS5, sysproxy.ModeSOCKS5},
		{proxy.ProtocolMixed, sysproxy.ModeHTTP, sysproxy.ModeHTTP},
	}
	for _, tc := range cases {
		if got := resolveEffectiveSysProxyMode(tc.proxyMode, tc.reqMode); got != tc.want {
			t.Errorf("resolveEffectiveSysProxyMode(%q, %q) = %q, want %q", tc.proxyMode, tc.reqMode, got, tc.want)
		}
	}
}

func TestClientConnectivityTestEndToEnd(t *testing.T) {
	// Target HTTP 204 endpoint.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// OProto server.
	var p oproto.PSKCredential
	_, _ = rand.Read(p.Handle[:])
	_, _ = rand.Read(p.Key[:])
	_, _ = rand.Read(p.ClientID[:])
	_, _ = rand.Read(p.ServerID[:])
	p.Route, p.Grant = 3, 5
	cred := oproto.EncodePSKCredential(p)

	peers, err := oproto.ParseTCPPeers([]oproto.TCPPeerConfig{{
		Credential:   cred,
		Targets:      []string{"*:*"},
		AllowPrivate: true,
		RouteTag:     "test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	netDialer := relay.NewDialer(5 * time.Second)
	go func() {
		_ = oproto.ServeTCPWithOptions(ctx, srvLn, peers, func(flowCtx context.Context, flow *oproto.TCPFlow, r oproto.Request) {
			defer flow.Close()
			target, derr := netDialer.DialContext(flowCtx, "tcp", r.Target)
			if derr != nil {
				_ = flow.HandshakeFailure(derr)
				return
			}
			defer target.Close()
			if flow.ConnHandshakeSuccess(target) == nil {
				relay.Stream(flowCtx, flow, target)
			}
		}, oproto.TCPServerOptions{})
	}()

	profile := oproto.ShareProfile{
		Method:     oproto.PSKMethod,
		Server:     srvLn.Addr().String(),
		Transport:  "tcp",
		Mux:        "auto",
		UDP:        "uot",
		Credential: p,
	}
	uri, err := profile.ShareURI()
	if err != nil {
		t.Fatal(err)
	}

	// Run client -test via share URI (no system proxy mutation in -test mode!).
	err = RunClient([]string{
		"-share-uri", uri,
		"-test",
		"-test-url", fmt.Sprintf("http://%s/generate_204", httpLn.Addr()),
	})
	if err != nil {
		t.Fatalf("RunClient -test failed: %v", err)
	}

	// Also verify URI parse & encode CLI helpers.
	if err := RunURI([]string{"parse", uri}); err != nil {
		t.Fatalf("RunURI parse failed: %v", err)
	}
	if err := RunURI([]string{"encode", "-server", srvLn.Addr().String(), "-cred", cred}); err != nil {
		t.Fatalf("RunURI encode failed: %v", err)
	}
	_ = io.Discard
}
