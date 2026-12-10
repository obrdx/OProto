// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/obrdx/OProto/pkg/oproto"
	"github.com/obrdx/OProto/internal/relay"
)

// ServerConfig is the JSON configuration schema for the OProto server.
type ServerConfig struct {
	Transport          string                 `json:"transport,omitempty"`
	Listen             string                 `json:"listen"`
	NativeUDP          bool                   `json:"native_udp,omitempty"`
	TCPPeers           []oproto.TCPPeerConfig `json:"tcp_peers,omitempty"`
	Shaping            *oproto.ShapingConfig  `json:"shaping,omitempty"`
	MemoryProfile      string                 `json:"memory_profile,omitempty"`
	TLS                oproto.TLSFiles        `json:"tls,omitempty"`
	Peers              []oproto.Policy        `json:"peers,omitempty"`
	UDPIdleSeconds     int                    `json:"udp_idle_seconds,omitempty"`
	DialTimeoutSeconds int                    `json:"dial_timeout_seconds,omitempty"`
	StatsListen        string                 `json:"stats_listen,omitempty"`
}

type serverMetrics struct {
	activeStreams atomic.Int64
	activeUDP     atomic.Int64
	totalStreams  atomic.Uint64
	totalUDP      atomic.Uint64
	upBytes       atomic.Int64
	downBytes     atomic.Int64
}

// RunServer executes the OProto server CLI.
func RunServer(args []string) error {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	fs := flag.NewFlagSet("oproto-server", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to server JSON config file")
	transport := fs.String("transport", "tcp", "transport mode when running without -c: tcp, quic, auto")
	listen := fs.String("listen", "0.0.0.0:9443", "listen address (host:port)")
	cred := fs.String("cred", "", "98-character OProto PSK credential (quick mode without -c)")
	targets := fs.String("targets", "*:*", "comma-separated allowed target rules in quick mode")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback destinations on wildcard rules")
	nativeUDP := fs.Bool("native-udp", true, "enable attached Native UDP on the same port (transport=tcp)")
	padding := fs.String("padding", "off", "traffic shaping padding mode: off, random, bucket")
	memProfile := fs.String("memory-profile", "normal", "memory profile: normal, low, minimal")
	statsListen := fs.String("stats", "", "optional loopback HTTP stats/health address (e.g. 127.0.0.1:9091)")
	checkOnly := fs.Bool("check", false, "validate configuration and exit without binding ports")
	verbose := fs.Bool("v", false, "verbose per-flow logging")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	var cfg ServerConfig
	if *cfgPath != "" {
		loaded, err := LoadServerConfig(*cfgPath)
		if err != nil {
			return fmt.Errorf("load config %s: %w", *cfgPath, err)
		}
		cfg = loaded
		if setFlags["stats"] {
			cfg.StatsListen = strings.TrimSpace(*statsListen)
		}
		if setFlags["memory-profile"] {
			cfg.MemoryProfile = strings.ToLower(strings.TrimSpace(*memProfile))
		}
	} else {
		if strings.TrimSpace(*cred) == "" {
			fmt.Fprintln(os.Stderr, "usage: oproto server -c server.json")
			fmt.Fprintln(os.Stderr, "   or: oproto server -listen 0.0.0.0:9443 -cred <98-char-cred> [-native-udp] [-allow-private]")
			return errors.New("missing server configuration (-c or -cred)")
		}
		ruleList := splitCSV(*targets)
		if len(ruleList) == 0 {
			ruleList = []string{"*:*"}
		}
		cfg = ServerConfig{
			Transport:     strings.ToLower(strings.TrimSpace(*transport)),
			Listen:        strings.TrimSpace(*listen),
			NativeUDP:     *nativeUDP,
			MemoryProfile: strings.ToLower(strings.TrimSpace(*memProfile)),
			StatsListen:   strings.TrimSpace(*statsListen),
			TCPPeers: []oproto.TCPPeerConfig{{
				Credential:   strings.TrimSpace(*cred),
				Targets:      ruleList,
				AllowPrivate: *allowPrivate,
				RouteTag:     "default",
			}},
		}
		if *padding != "" && *padding != "off" {
			dyn := true
			cfg.Shaping = &oproto.ShapingConfig{
				DynamicRecord: &dyn,
				PaddingMode:   *padding,
			}
		}
	}

	resolved, err := ValidateServerConfig(cfg)
	if err != nil {
		return fmt.Errorf("invalid server config: %w", err)
	}
	if *checkOnly {
		log.Printf("Server config valid (transport=%s listen=%s native_udp=%v tcp_peers=%d quic_peers=%d)",
			resolved.Transport, resolved.Listen, resolved.NativeUDP, len(resolved.TCPPeers), len(resolved.Peers))
		return nil
	}

	oproto.SetMemoryProfile(resolved.MemoryProfile)

	ctx, finishShutdown := NotifyShutdown(context.Background(), false)
	defer finishShutdown()

	if err := runServer(ctx, resolved, *cfgPath, *verbose); err != nil && ctx.Err() == nil {
		return fmt.Errorf("oproto-server exited: %w", err)
	}
	log.Println("oproto-server stopped cleanly")
	return nil
}

// LoadServerConfig parses a server JSON configuration file strictly.
func LoadServerConfig(path string) (ServerConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return ServerConfig{}, err
	}
	defer f.Close()
	var cfg ServerConfig
	dec := json.NewDecoder(io.LimitReader(f, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return ServerConfig{}, err
	}
	return cfg, nil
}

// ValidateServerConfig normalizes defaults and validates server settings.
func ValidateServerConfig(cfg ServerConfig) (ServerConfig, error) {
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		return cfg, errors.New("listen address is required")
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cfg, fmt.Errorf("invalid listen address %q: %w", cfg.Listen, err)
	}
	if err := oproto.ValidateShapingConfig(cfg.Shaping); err != nil {
		return cfg, err
	}
	memProf, err := validateMemoryProfile(cfg.MemoryProfile)
	if err != nil {
		return cfg, err
	}
	cfg.MemoryProfile = memProf

	switch cfg.Transport {
	case "tcp":
		if _, err := oproto.ParseTCPPeers(cfg.TCPPeers); err != nil {
			return cfg, err
		}
	case "quic":
		tlsCfg, err := cfg.TLS.Load("")
		if err != nil {
			return cfg, err
		}
		if _, err := oproto.NewServer(tlsCfg, cfg.Peers); err != nil {
			return cfg, err
		}
	case "auto":
		if cfg.NativeUDP {
			return cfg, errors.New("transport=auto uses QUIC on UDP and Native TCP+UoT on TCP; set native_udp=false")
		}
		if _, err := oproto.ParseTCPPeers(cfg.TCPPeers); err != nil {
			return cfg, err
		}
		tlsCfg, err := cfg.TLS.Load("")
		if err != nil {
			return cfg, err
		}
		if _, err := oproto.NewServer(tlsCfg, cfg.Peers); err != nil {
			return cfg, err
		}
	default:
		return cfg, fmt.Errorf("unsupported transport %q (expected tcp, quic, or auto)", cfg.Transport)
	}
	return cfg, nil
}

func runServer(ctx context.Context, cfg ServerConfig, cfgPath string, verbose bool) error {
	dialTimeout := time.Duration(cfg.DialTimeoutSeconds) * time.Second
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	udpIdle := time.Duration(cfg.UDPIdleSeconds) * time.Second
	if udpIdle <= 0 {
		udpIdle = relay.DefaultUDPIdleTimeout
	}

	dialer := relay.NewDialer(dialTimeout)
	dnsCache := relay.NewUDPDNSCache(30*time.Second, 4096)
	metrics := &serverMetrics{}

	handleTCPFlow := func(flowCtx context.Context, flow *oproto.TCPFlow, r oproto.Request) {
		defer flow.Close()
		if flow.IsDatagram() {
			metrics.activeUDP.Add(1)
			metrics.totalUDP.Add(1)
			defer metrics.activeUDP.Add(-1)
			if verbose {
				log.Printf("[udp] route=%q target=%s fullcone=%v", r.RouteTag, r.Target, flow.HasPacketAddr())
			}
			up, down, _ := relay.ServeUDPFlow(flowCtx, flow, r.Target, udpIdle, dnsCache)
			metrics.upBytes.Add(up)
			metrics.downBytes.Add(down)
			return
		}

		metrics.activeStreams.Add(1)
		metrics.totalStreams.Add(1)
		defer metrics.activeStreams.Add(-1)
		if verbose {
			log.Printf("[tcp] route=%q target=%s", r.RouteTag, r.Target)
		}
		target, err := dialer.DialContext(flowCtx, "tcp", r.Target)
		if err != nil {
			_ = flow.HandshakeFailure(err)
			return
		}
		defer target.Close()
		if err := flow.ConnHandshakeSuccess(target); err != nil {
			return
		}
		up, down := relay.Stream(flowCtx, flow, target)
		metrics.upBytes.Add(up)
		metrics.downBytes.Add(down)
	}

	var (
		peerStore  *oproto.TCPPeerStore
		quicServer *oproto.Server
	)

	if cfg.StatsListen != "" {
		if err := startStatsHTTP(ctx, cfg.StatsListen, func() any {
			var snap oproto.InboundSnapshot
			if peerStore != nil {
				snap = peerStore.Snapshot()
				snap.Transport = cfg.Transport
				snap.NativeUDP = cfg.NativeUDP
			}
			if quicServer != nil {
				qSnap := quicServer.Snapshot()
				if peerStore == nil {
					snap = qSnap
				} else {
					snap.ActiveLinks += qSnap.ActiveLinks
					snap.ActiveFlows += qSnap.ActiveFlows
				}
			}
			return map[string]any{
				"version":        Version,
				"inbound":        snap,
				"active_streams": metrics.activeStreams.Load(),
				"active_udp":     metrics.activeUDP.Load(),
				"total_streams":  metrics.totalStreams.Load(),
				"total_udp":      metrics.totalUDP.Load(),
				"up_bytes":       metrics.upBytes.Load(),
				"down_bytes":     metrics.downBytes.Load(),
			}
		}); err != nil {
			return fmt.Errorf("stats listener: %w", err)
		}
	}

	switch cfg.Transport {
	case "tcp":
		peers, err := oproto.ParseTCPPeers(cfg.TCPPeers)
		if err != nil {
			return err
		}
		peerStore = oproto.NewTCPPeerStore(peers)
		startReloadWatcher(ctx, cfgPath, peerStore)

		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		defer ln.Close()

		var hub *oproto.NativeUDPHub
		if cfg.NativeUDP {
			udpSock, err := net.ListenPacket("udp", ln.Addr().String())
			if err != nil {
				return fmt.Errorf("bind native UDP on %s: %w", ln.Addr(), err)
			}
			defer udpSock.Close()
			relay.TuneUDPConn(udpSock, relay.DefaultSocketBuffer)
			hub = oproto.NewNativeUDPHub(udpSock)
			defer hub.Close()
		}

		log.Printf("OProto server listening on %s (transport=tcp native_udp=%v peers=%d)", ln.Addr(), cfg.NativeUDP, len(peers))
		return oproto.ServeTCPWithOptions(ctx, ln, nil, handleTCPFlow, oproto.TCPServerOptions{
			PeerStore: peerStore,
			Hub:       hub,
			Shaping:   cfg.Shaping,
		})

	case "quic":
		tlsConfig, err := cfg.TLS.Load("")
		if err != nil {
			return err
		}
		quicServer, err = oproto.NewServer(tlsConfig, cfg.Peers, func(flowCtx context.Context, flow *oproto.DatagramFlow, r oproto.Request) {
			defer flow.Close()
			metrics.activeUDP.Add(1)
			metrics.totalUDP.Add(1)
			defer metrics.activeUDP.Add(-1)
			if verbose {
				log.Printf("[quic-udp] route=%q target=%s fullcone=%v", r.RouteTag, r.Target, flow.HasPacketAddr())
			}
			up, down, _ := relay.ServeUDPFlow(flowCtx, flow, r.Target, udpIdle, dnsCache)
			metrics.upBytes.Add(up)
			metrics.downBytes.Add(down)
		})
		if err != nil {
			return err
		}
		sock, err := net.ListenPacket("udp", cfg.Listen)
		if err != nil {
			return err
		}
		defer sock.Close()
		relay.TuneUDPConn(sock, relay.DefaultSocketBuffer)
		ql, err := quicServer.Listen(sock)
		if err != nil {
			return err
		}
		log.Printf("OProto QUIC server listening on %s (peers=%d)", sock.LocalAddr(), len(cfg.Peers))
		return quicServer.Serve(ctx, ql, func(flowCtx context.Context, flow *oproto.Stream, r oproto.Request) {
			defer flow.Close()
			metrics.activeStreams.Add(1)
			metrics.totalStreams.Add(1)
			defer metrics.activeStreams.Add(-1)
			if verbose {
				log.Printf("[quic-tcp] route=%q target=%s", r.RouteTag, r.Target)
			}
			target, err := dialer.DialContext(flowCtx, "tcp", r.Target)
			if err != nil {
				_ = flow.HandshakeFailure(err)
				return
			}
			defer target.Close()
			if err := flow.ConnHandshakeSuccess(target); err != nil {
				return
			}
			up, down := relay.Stream(flowCtx, flow, target)
			metrics.upBytes.Add(up)
			metrics.downBytes.Add(down)
		})

	case "auto":
		peers, err := oproto.ParseTCPPeers(cfg.TCPPeers)
		if err != nil {
			return err
		}
		peerStore = oproto.NewTCPPeerStore(peers)
		startReloadWatcher(ctx, cfgPath, peerStore)

		tlsConfig, err := cfg.TLS.Load("")
		if err != nil {
			return err
		}
		quicServer, err = oproto.NewServer(tlsConfig, cfg.Peers, func(flowCtx context.Context, flow *oproto.DatagramFlow, r oproto.Request) {
			defer flow.Close()
			metrics.activeUDP.Add(1)
			metrics.totalUDP.Add(1)
			defer metrics.activeUDP.Add(-1)
			up, down, _ := relay.ServeUDPFlow(flowCtx, flow, r.Target, udpIdle, dnsCache)
			metrics.upBytes.Add(up)
			metrics.downBytes.Add(down)
		})
		if err != nil {
			return err
		}
		tcpLn, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		defer tcpLn.Close()
		udpSock, err := net.ListenPacket("udp", tcpLn.Addr().String())
		if err != nil {
			return err
		}
		defer udpSock.Close()
		relay.TuneUDPConn(udpSock, relay.DefaultSocketBuffer)
		ql, err := quicServer.Listen(udpSock)
		if err != nil {
			return err
		}

		log.Printf("OProto dual server listening on %s (QUIC UDP + Native TCP/UoT, tcp_peers=%d, quic_peers=%d)", tcpLn.Addr(), len(peers), len(cfg.Peers))
		runCtx, runCancel := context.WithCancel(ctx)
		defer runCancel()
		errCh := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			errCh <- oproto.ServeTCPWithOptions(runCtx, tcpLn, nil, handleTCPFlow, oproto.TCPServerOptions{
				PeerStore: peerStore,
				Shaping:   cfg.Shaping,
			})
		}()
		go func() {
			defer wg.Done()
			errCh <- quicServer.Serve(runCtx, ql, func(flowCtx context.Context, flow *oproto.Stream, r oproto.Request) {
				defer flow.Close()
				metrics.activeStreams.Add(1)
				metrics.totalStreams.Add(1)
				defer metrics.activeStreams.Add(-1)
				target, err := dialer.DialContext(flowCtx, "tcp", r.Target)
				if err != nil {
					_ = flow.HandshakeFailure(err)
					return
				}
				defer target.Close()
				if err := flow.ConnHandshakeSuccess(target); err != nil {
					return
				}
				up, down := relay.Stream(flowCtx, flow, target)
				metrics.upBytes.Add(up)
				metrics.downBytes.Add(down)
			})
		}()
		firstErr := <-errCh
		runCancel()
		wg.Wait()
		return firstErr

	default:
		return fmt.Errorf("unsupported transport %q", cfg.Transport)
	}
}
