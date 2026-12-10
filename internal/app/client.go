// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/obrdx/OProto/pkg/oproto"
	"github.com/obrdx/OProto/internal/proxy"
	"github.com/obrdx/OProto/internal/relay"
	"github.com/obrdx/OProto/internal/sysproxy"
)

// ForwardSpec defines a direct local TCP or UDP port forwarder.
type ForwardSpec struct {
	Listen string `json:"listen"`
	Target string `json:"target"`
	UDP    bool   `json:"udp,omitempty"`
}

// ClientConfig is the JSON configuration schema for the OProto client.
type ClientConfig struct {
	Transport           string                               `json:"transport,omitempty"`
	ShareURI            string                               `json:"share_uri,omitempty"`
	Server              string                               `json:"server,omitempty"`
	ServerName          string                               `json:"server_name,omitempty"`
	Credential          string                               `json:"credential,omitempty"`
	Route               uint64                               `json:"route_id,omitempty"`
	Grant               uint64                               `json:"grant_ref,omitempty"`
	TLS                 oproto.TLSFiles                      `json:"tls,omitempty"`
	CertificateProfiles map[string]oproto.CertificateProfile `json:"certificate_profiles,omitempty"`
	Mux                 string                               `json:"mux,omitempty"`
	MaxLinks            int                                  `json:"max_links,omitempty"`
	UDP                 string                               `json:"udp,omitempty"`
	UDPPort             uint16                               `json:"udp_port,omitempty"`
	QuicMode            string                               `json:"quic_mode,omitempty"`
	Shaping             *oproto.ShapingConfig                `json:"shaping,omitempty"`
	MemoryProfile       string                               `json:"memory_profile,omitempty"`
	Listen              string                               `json:"listen,omitempty"`
	ProxyMode           string                               `json:"proxy_mode,omitempty"`
	Username            string                               `json:"username,omitempty"`
	Password            string                               `json:"password,omitempty"`
	SystemProxy         *bool                                `json:"system_proxy,omitempty"`
	SystemProxyMode     string                               `json:"system_proxy_mode,omitempty"`
	SystemProxyBypass   []string                             `json:"system_proxy_bypass,omitempty"`
	Routing             *proxy.RoutingConfig                 `json:"routing,omitempty"`
	Forwards            []ForwardSpec                        `json:"forwards,omitempty"`
	UDPIdleSeconds      int                                  `json:"udp_idle_seconds,omitempty"`
	MaxConnections      int                                  `json:"max_connections,omitempty"`
	StatsListen         string                               `json:"stats_listen,omitempty"`
}

// ClientTransport adapts TCPClient, QUIC Client, or DualClient to proxy.Dialer.
type ClientTransport struct {
	tcp      *oproto.TCPClient
	quic     *oproto.Client
	dual     *oproto.DualClient
	route    uint64
	grant    uint64
	allowUDP bool
	quicMode string
}

func (t *ClientTransport) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	canonical, err := oproto.CanonicalTarget(target)
	if err != nil {
		return nil, err
	}
	req := oproto.Request{Route: t.route, Grant: t.grant, HopLimit: 8, Target: canonical}
	switch {
	case t.dual != nil:
		return t.dual.Open(ctx, req)
	case t.tcp != nil:
		return t.tcp.Open(ctx, req)
	case t.quic != nil:
		return t.quic.Open(ctx, req)
	default:
		return nil, errors.New("no OProto transport initialized")
	}
}

func (t *ClientTransport) OpenPacket(ctx context.Context, target string, packetAddr bool) (relay.PacketFlow, error) {
	if !t.allowUDP {
		return nil, errors.New("OProto UDP disabled by configuration")
	}
	canonical, err := oproto.CanonicalTarget(target)
	if err != nil {
		return nil, err
	}
	if t.quicMode == oproto.QuicModeReject {
		if _, portStr, splitErr := net.SplitHostPort(canonical); splitErr == nil && portStr == "443" {
			return nil, errors.New("OProto QUIC over UDP/443 rejected by policy")
		}
	}
	req := oproto.Request{Route: t.route, Grant: t.grant, HopLimit: 8, Target: canonical, PacketAddr: packetAddr}
	switch {
	case t.dual != nil:
		pc, err := t.dual.OpenPacket(ctx, req)
		if err != nil {
			return nil, err
		}
		pf, ok := pc.(relay.PacketFlow)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("unexpected packet flow type")
		}
		return pf, nil
	case t.tcp != nil:
		return t.tcp.OpenPacket(ctx, req)
	case t.quic != nil:
		flow, err := t.quic.OpenDatagram(ctx, req)
		if err != nil {
			return nil, err
		}
		if t.quicMode != "" {
			flow.SetQuicMode(t.quicMode)
		}
		return flow, nil
	default:
		return nil, errors.New("no OProto transport initialized")
	}
}

func (t *ClientTransport) Snapshot() oproto.OutboundSnapshot {
	switch {
	case t.dual != nil:
		return t.dual.Snapshot()
	case t.tcp != nil:
		return t.tcp.Snapshot()
	case t.quic != nil:
		return t.quic.Snapshot()
	default:
		return oproto.OutboundSnapshot{}
	}
}

func (t *ClientTransport) Close() {
	if t.dual != nil {
		_ = t.dual.Close()
		return
	}
	if t.tcp != nil {
		_ = t.tcp.Close()
	}
	if t.quic != nil {
		_ = t.quic.Close()
	}
}

// RunClient executes the OProto bare-core client CLI.
func RunClient(args []string) error {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	fs := flag.NewFlagSet("oproto-client", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to client JSON config file")
	transport := fs.String("transport", "tcp", "transport mode without -c: tcp, quic, auto")
	serverAddr := fs.String("server", "", "OProto server address (host:port)")
	cred := fs.String("cred", "", "98-character OProto PSK credential")
	shareURI := fs.String("share-uri", "", "OProto share URI (oproto://op1-aes128gcm:...)")
	listen := fs.String("listen", "127.0.0.1:1080", "local SOCKS5/Mixed proxy listen address")
	proxyMode := fs.String("proxy-mode", "mixed", "local proxy protocol: mixed (SOCKS5+HTTP), socks5, http")
	systemProxy := fs.Bool("system-proxy", true, "automatically configure OS system proxy when serving local proxy")
	systemProxyMode := fs.String("system-proxy-mode", "auto", "OS system proxy protocol: auto (SOCKS5+HTTP), socks5, http")
	bypassCSV := fs.String("bypass", "", "comma-separated OS system proxy bypass domains/CIDRs (defaults to LAN/loopback)")
	bypassPrivate := fs.Bool("bypass-private", false, "route loopback/private/LAN targets directly without tunneling")
	clearSysProxy := fs.Bool("clear-sysproxy", false, "disable/clear OS system proxy settings and exit")
	udpMode := fs.String("udp", "auto", "UDP carrier mode: auto, native, uot, off")
	udpPort := fs.Uint("udp-port", 0, "optional alternate server UDP port for native UDP or QUIC")
	quicMode := fs.String("quic-mode", "allow", "proxied QUIC policy: allow, reject_on_uot, reject")
	maxLinks := fs.Int("max-links", 8, "max pooled OProto TCP links (1-32)")
	muxMode := fs.String("mux", "auto", "multiplexing mode: auto, on, off")
	padding := fs.String("padding", "off", "traffic shaping padding mode: off, random, bucket")
	memProfile := fs.String("memory-profile", "normal", "memory profile: normal, low, minimal")
	statsListen := fs.String("stats", "", "optional loopback HTTP stats/health address (e.g. 127.0.0.1:9092)")
	checkOnly := fs.Bool("check", false, "validate configuration and exit without connecting")
	testMode := fs.Bool("test", false, "run an end-to-end HTTP connectivity and latency check over OProto and exit")
	testURL := fs.String("test-url", "https://cp.cloudflare.com/generate_204", "URL used with -test")
	benchTarget := fs.String("bench-target", "", "run throughput benchmark against echo/sink target (host:port) instead of serving")
	benchBytes := fs.Int64("bench-bytes", 128<<20, "bytes per stream in benchmark mode")
	benchStreams := fs.Int("bench-streams", 4, "concurrent streams in benchmark mode")
	verbose := fs.Bool("v", false, "verbose per-connection logging")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if *clearSysProxy {
		if err := sysproxy.Clear(); err != nil {
			return fmt.Errorf("clear system proxy: %w", err)
		}
		log.Println("System proxy cleared")
		return nil
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	var cfg ClientConfig
	if *cfgPath != "" {
		loaded, err := LoadClientConfig(*cfgPath)
		if err != nil {
			return fmt.Errorf("load config %s: %w", *cfgPath, err)
		}
		cfg = loaded
		// Explicit CLI flags override JSON fields.
		if setFlags["listen"] {
			cfg.Listen = strings.TrimSpace(*listen)
		}
		if setFlags["proxy-mode"] {
			cfg.ProxyMode = strings.ToLower(strings.TrimSpace(*proxyMode))
		}
		if setFlags["system-proxy"] {
			v := *systemProxy
			cfg.SystemProxy = &v
		}
		if setFlags["system-proxy-mode"] {
			cfg.SystemProxyMode = strings.ToLower(strings.TrimSpace(*systemProxyMode))
		}
		if setFlags["bypass"] {
			cfg.SystemProxyBypass = splitCSV(*bypassCSV)
		}
		if setFlags["bypass-private"] {
			if cfg.Routing == nil {
				cfg.Routing = &proxy.RoutingConfig{}
			}
			cfg.Routing.BypassPrivate = *bypassPrivate
		}
		if setFlags["udp"] {
			cfg.UDP = strings.ToLower(strings.TrimSpace(*udpMode))
		}
		if setFlags["udp-port"] {
			if *udpPort > 65535 {
				return fmt.Errorf("invalid udp-port %d", *udpPort)
			}
			cfg.UDPPort = uint16(*udpPort)
		}
		if setFlags["quic-mode"] {
			cfg.QuicMode = strings.ToLower(strings.TrimSpace(*quicMode))
		}
		if setFlags["max-links"] {
			cfg.MaxLinks = *maxLinks
		}
		if setFlags["mux"] {
			cfg.Mux = strings.ToLower(strings.TrimSpace(*muxMode))
		}
		if setFlags["memory-profile"] {
			cfg.MemoryProfile = strings.ToLower(strings.TrimSpace(*memProfile))
		}
		if setFlags["stats"] {
			cfg.StatsListen = strings.TrimSpace(*statsListen)
		}
	} else {
		if strings.TrimSpace(*shareURI) == "" && (strings.TrimSpace(*serverAddr) == "" || strings.TrimSpace(*cred) == "") {
			fmt.Fprintln(os.Stderr, "usage: oproto client -c client.json")
			fmt.Fprintln(os.Stderr, "   or: oproto client -server host:9443 -cred <98-char-cred> [-listen 127.0.0.1:1080] [-system-proxy=true]")
			fmt.Fprintln(os.Stderr, "   or: oproto client -share-uri \"oproto://op1-aes128gcm:<cred>@host:9443\" [-listen 127.0.0.1:1080]")
			return errors.New("missing client configuration (-c, -share-uri, or -server + -cred)")
		}
		if *udpPort > 65535 {
			return fmt.Errorf("invalid udp-port %d", *udpPort)
		}
		sp := *systemProxy
		cfg = ClientConfig{
			Transport:         strings.ToLower(strings.TrimSpace(*transport)),
			ShareURI:          strings.TrimSpace(*shareURI),
			Server:            strings.TrimSpace(*serverAddr),
			Credential:        strings.TrimSpace(*cred),
			Listen:            strings.TrimSpace(*listen),
			ProxyMode:         strings.ToLower(strings.TrimSpace(*proxyMode)),
			SystemProxy:       &sp,
			SystemProxyMode:   strings.ToLower(strings.TrimSpace(*systemProxyMode)),
			SystemProxyBypass: splitCSV(*bypassCSV),
			UDP:               strings.ToLower(strings.TrimSpace(*udpMode)),
			UDPPort:           uint16(*udpPort),
			QuicMode:          strings.ToLower(strings.TrimSpace(*quicMode)),
			MaxLinks:          *maxLinks,
			Mux:               strings.ToLower(strings.TrimSpace(*muxMode)),
			MemoryProfile:     strings.ToLower(strings.TrimSpace(*memProfile)),
			StatsListen:       strings.TrimSpace(*statsListen),
		}
		if *bypassPrivate {
			cfg.Routing = &proxy.RoutingConfig{BypassPrivate: true}
		}
		if *padding != "" && *padding != "off" {
			dyn := true
			cfg.Shaping = &oproto.ShapingConfig{
				DynamicRecord: &dyn,
				PaddingMode:   *padding,
			}
		}
	}

	resolved, err := ValidateClientConfig(cfg)
	if err != nil {
		return fmt.Errorf("invalid client config: %w", err)
	}
	if *checkOnly {
		log.Printf("Client config valid (transport=%s server=%s listen=%s proxy_mode=%s system_proxy=%v udp=%s max_links=%d)",
			resolved.Transport, resolved.Server, resolved.Listen, resolved.ProxyMode, resolved.systemProxyEnabled(), resolved.UDP, resolved.MaxLinks)
		return nil
	}

	oproto.SetMemoryProfile(resolved.MemoryProfile)

	ctx, finishShutdown := NotifyShutdown(context.Background(), true)
	defer finishShutdown()

	tr, err := BuildClientTransport(ctx, resolved)
	if err != nil {
		return fmt.Errorf("init transport: %w", err)
	}
	defer tr.Close()

	if *testMode {
		return runConnectivityTest(ctx, tr, *testURL)
	}
	if *benchTarget != "" {
		return runBenchmark(ctx, tr, *benchTarget, *benchBytes, *benchStreams)
	}

	if err := runClient(ctx, tr, resolved, *verbose); err != nil && ctx.Err() == nil {
		return fmt.Errorf("oproto-client exited: %w", err)
	}
	log.Println("oproto-client stopped cleanly")
	return nil
}

func (c ClientConfig) systemProxyEnabled() bool {
	if c.Listen == "" {
		return false
	}
	if c.SystemProxy == nil {
		return true
	}
	return *c.SystemProxy
}

// LoadClientConfig parses a client JSON configuration file strictly.
func LoadClientConfig(path string) (ClientConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return ClientConfig{}, err
	}
	defer f.Close()
	var cfg ClientConfig
	dec := json.NewDecoder(io.LimitReader(f, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return ClientConfig{}, err
	}
	return cfg, nil
}

// ValidateClientConfig normalizes defaults and validates all client settings
// without dialing any network socket.
func ValidateClientConfig(cfg ClientConfig) (ClientConfig, error) {
	if cfg.ShareURI != "" {
		profile, err := oproto.ParseShareURI(cfg.ShareURI)
		if err != nil {
			return cfg, err
		}
		cfg.Server = profile.Server
		if cfg.Mux == "" {
			cfg.Mux = profile.Mux
		}
		if cfg.UDP == "" {
			cfg.UDP = profile.UDP
		}
		if cfg.UDPPort == 0 && profile.UDPPort != 0 {
			cfg.UDPPort = profile.UDPPort
		}
		switch profile.Method {
		case oproto.PSKMethod:
			cfg.Transport = "tcp"
			cfg.Credential = oproto.EncodePSKCredential(profile.Credential)
		case oproto.MTLSMethod:
			if _, err := profile.ResolveCertificate(cfg.CertificateProfiles); err != nil {
				return cfg, err
			}
			cfg.Transport = "quic"
			cfg.Route = profile.Credential.Route
			cfg.Grant = profile.Credential.Grant
		}
	}
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	cfg.Mux = strings.ToLower(strings.TrimSpace(cfg.Mux))
	if cfg.Mux == "" {
		cfg.Mux = "auto"
	}
	switch cfg.Mux {
	case "auto", "on", "off":
	default:
		return cfg, fmt.Errorf("invalid mux mode %q (expected auto, on, or off)", cfg.Mux)
	}
	cfg.UDP = strings.ToLower(strings.TrimSpace(cfg.UDP))
	if cfg.UDP == "" {
		cfg.UDP = "auto"
	}
	cfg.QuicMode = strings.ToLower(strings.TrimSpace(cfg.QuicMode))
	if cfg.QuicMode == "" {
		cfg.QuicMode = oproto.QuicModeAllow
	}
	if err := oproto.ValidateQuicMode(cfg.QuicMode); err != nil {
		return cfg, err
	}
	if err := oproto.ValidateShapingConfig(cfg.Shaping); err != nil {
		return cfg, err
	}
	memProf, err := validateMemoryProfile(cfg.MemoryProfile)
	if err != nil {
		return cfg, err
	}
	cfg.MemoryProfile = memProf

	if cfg.MaxLinks <= 0 {
		cfg.MaxLinks = 8
	}
	if cfg.MaxLinks > 32 {
		cfg.MaxLinks = 32
	}
	if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
		return cfg, fmt.Errorf("invalid server address %q: %w", cfg.Server, err)
	}
	if cfg.Listen == "" && len(cfg.Forwards) == 0 {
		cfg.Listen = "127.0.0.1:1080"
	}
	proto, err := proxy.ParseProtocol(cfg.ProxyMode)
	if err != nil {
		return cfg, err
	}
	cfg.ProxyMode = string(proto)

	spMode, err := sysproxy.ParseMode(cfg.SystemProxyMode)
	if err != nil {
		return cfg, err
	}
	cfg.SystemProxyMode = string(spMode)

	if _, err := proxy.NewRouter(cfg.Routing); err != nil {
		return cfg, err
	}

	switch cfg.Transport {
	case "tcp":
		p, err := oproto.ParsePSKCredential(cfg.Credential)
		if err != nil {
			return cfg, err
		}
		if (cfg.Route != 0 && cfg.Route != p.Route) || (cfg.Grant != 0 && cfg.Grant != p.Grant) {
			return cfg, errors.New("route_id or grant_ref conflicts with PSK credential")
		}
		switch cfg.UDP {
		case "auto", "native", "uot", "off":
		default:
			return cfg, fmt.Errorf("invalid udp mode %q (expected auto, native, uot, or off)", cfg.UDP)
		}
	case "quic":
		if cfg.ShareURI == "" {
			if _, err := cfg.TLS.Load(cfg.ServerName); err != nil {
				return cfg, err
			}
		}
		if cfg.Route == 0 || cfg.Grant == 0 {
			return cfg, errors.New("QUIC transport requires route_id and grant_ref")
		}
		switch cfg.UDP {
		case "auto", "quic", "off":
		default:
			return cfg, fmt.Errorf("invalid QUIC udp mode %q (expected auto, quic, or off)", cfg.UDP)
		}
	case "auto":
		p, err := oproto.ParsePSKCredential(cfg.Credential)
		if err != nil {
			return cfg, err
		}
		if (cfg.Route != 0 && cfg.Route != p.Route) || (cfg.Grant != 0 && cfg.Grant != p.Grant) {
			return cfg, errors.New("route_id or grant_ref conflicts with PSK credential")
		}
		if _, err := cfg.TLS.Load(cfg.ServerName); err != nil {
			return cfg, err
		}
	default:
		return cfg, fmt.Errorf("unsupported transport %q (expected tcp, quic, or auto)", cfg.Transport)
	}
	return cfg, nil
}

// BuildClientTransport initializes and starts the OProto transport client for cfg.
func BuildClientTransport(ctx context.Context, cfg ClientConfig) (*ClientTransport, error) {
	var importedTLS *tls.Config
	if cfg.ShareURI != "" {
		profile, err := oproto.ParseShareURI(cfg.ShareURI)
		if err != nil {
			return nil, err
		}
		if profile.Method == oproto.MTLSMethod {
			importedTLS, err = profile.ResolveCertificate(cfg.CertificateProfiles)
			if err != nil {
				return nil, err
			}
		}
	}

	udpServerAddr := cfg.Server
	if cfg.UDPPort != 0 {
		host, _, err := net.SplitHostPort(cfg.Server)
		if err != nil {
			return nil, err
		}
		udpServerAddr = net.JoinHostPort(host, strconv.Itoa(int(cfg.UDPPort)))
	}

	dialer := relay.NewDialer(10 * time.Second)
	dialTCP := func(dctx context.Context) (net.Conn, error) {
		c, err := dialer.DialContext(dctx, "tcp", cfg.Server)
		if err == nil {
			relay.TuneTCPConn(c, relay.DefaultSocketBuffer)
		}
		return c, err
	}
	dialUDP := func(dctx context.Context) (net.Conn, error) {
		c, err := dialer.DialContext(dctx, "udp", udpServerAddr)
		if err == nil {
			if pc, ok := c.(net.PacketConn); ok {
				relay.TuneUDPConn(pc, relay.DefaultSocketBuffer)
			}
		}
		return c, err
	}

	allowUDP := cfg.UDP != "off"

	switch cfg.Transport {
	case "tcp":
		p, err := oproto.ParsePSKCredential(cfg.Credential)
		if err != nil {
			return nil, err
		}
		var nativeOpts []oproto.NativeUDPOptions
		switch cfg.UDP {
		case "auto":
			nativeOpts = append(nativeOpts, oproto.NativeUDPOptions{Dial: dialUDP, Required: false})
		case "native":
			nativeOpts = append(nativeOpts, oproto.NativeUDPOptions{Dial: dialUDP, Required: true})
		case "uot", "off":
		}
		tc := oproto.NewTCPClient(ctx, p, cfg.Mux == "off", dialTCP, nativeOpts...)
		tc.SetMaxLinks(cfg.MaxLinks)
		if err := tc.SetQuicMode(cfg.QuicMode); err != nil {
			_ = tc.Close()
			return nil, err
		}
		if err := tc.SetShaping(cfg.Shaping); err != nil {
			_ = tc.Close()
			return nil, err
		}
		tc.Start()
		return &ClientTransport{tcp: tc, route: p.Route, grant: p.Grant, allowUDP: allowUDP, quicMode: cfg.QuicMode}, nil

	case "quic":
		tlsCfg := importedTLS
		if tlsCfg == nil {
			var err error
			tlsCfg, err = cfg.TLS.Load(cfg.ServerName)
			if err != nil {
				return nil, err
			}
		}
		qc, err := oproto.NewClient(tlsCfg, dialUDP, oproto.ClientOptions{
			MuxOff:           cfg.Mux == "off",
			DisableDatagrams: !allowUDP,
		})
		if err != nil {
			return nil, err
		}
		return &ClientTransport{quic: qc, route: cfg.Route, grant: cfg.Grant, allowUDP: allowUDP, quicMode: cfg.QuicMode}, nil

	case "auto":
		p, err := oproto.ParsePSKCredential(cfg.Credential)
		if err != nil {
			return nil, err
		}
		tlsCfg := importedTLS
		if tlsCfg == nil {
			tlsCfg, err = cfg.TLS.Load(cfg.ServerName)
			if err != nil {
				return nil, err
			}
		}
		qc, err := oproto.NewClient(tlsCfg, dialUDP, oproto.ClientOptions{
			MuxOff:           cfg.Mux == "off",
			DisableDatagrams: !allowUDP,
			HandshakeTimeout: 2 * time.Second,
		})
		if err != nil {
			return nil, err
		}
		tc := oproto.NewTCPClient(ctx, p, cfg.Mux == "off", dialTCP)
		tc.SetMaxLinks(cfg.MaxLinks)
		if err := tc.SetQuicMode(cfg.QuicMode); err != nil {
			_ = qc.Close()
			_ = tc.Close()
			return nil, err
		}
		if err := tc.SetShaping(cfg.Shaping); err != nil {
			_ = qc.Close()
			_ = tc.Close()
			return nil, err
		}
		dc, err := oproto.NewDualClient(qc, tc)
		if err != nil {
			_ = qc.Close()
			_ = tc.Close()
			return nil, err
		}
		if err := dc.SetQuicMode(cfg.QuicMode); err != nil {
			_ = dc.Close()
			return nil, err
		}
		dc.Start()
		return &ClientTransport{dual: dc, route: p.Route, grant: p.Grant, allowUDP: allowUDP, quicMode: cfg.QuicMode}, nil

	default:
		return nil, fmt.Errorf("unsupported transport %q", cfg.Transport)
	}
}

func resolveEffectiveSysProxyMode(proxyMode proxy.Protocol, reqMode sysproxy.Mode) sysproxy.Mode {
	if reqMode != sysproxy.ModeAuto {
		return reqMode
	}
	switch proxyMode {
	case proxy.ProtocolSOCKS5:
		return sysproxy.ModeSOCKS5
	case proxy.ProtocolHTTP:
		return sysproxy.ModeHTTP
	default:
		return sysproxy.ModeAuto
	}
}

func runClient(ctx context.Context, tr *ClientTransport, cfg ClientConfig, verbose bool) error {
	udpIdle := time.Duration(cfg.UDPIdleSeconds) * time.Second
	if udpIdle <= 0 {
		udpIdle = relay.DefaultUDPIdleTimeout
	}

	router, err := proxy.NewRouter(cfg.Routing)
	if err != nil {
		return err
	}

	var (
		mixed         *proxy.MixedServer
		sysProxyMgr   sysproxy.Manager
		sysProxyState sysproxy.Status
		disableOnce   sync.Once
		wg            sync.WaitGroup
	)
	disableSysProxy := func() {
		disableOnce.Do(func() {
			if sysProxyMgr != nil {
				if err := sysProxyMgr.Disable(); err != nil {
					log.Printf("Warning: failed to restore system proxy: %v", err)
				} else {
					log.Println("System proxy restored to previous settings")
				}
			}
		})
	}
	defer disableSysProxy()

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	errCh := make(chan error, 1+len(cfg.Forwards))

	if cfg.Listen != "" {
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		proto, _ := proxy.ParseProtocol(cfg.ProxyMode)
		mixed = proxy.NewMixedServer(tr, proxy.MixedOptions{
			Listen:         ln.Addr().String(),
			Protocol:       proto,
			Username:       cfg.Username,
			Password:       cfg.Password,
			MaxConnections: cfg.MaxConnections,
			UDPIdleTimeout: udpIdle,
			AllowUDP:       tr.allowUDP,
			Router:         router,
			OnConnect: func(p, target string) {
				if verbose {
					log.Printf("[%s] -> %s", p, target)
				}
			},
		})
		log.Printf("OProto client %s proxy listening on %s -> %s (transport=%s udp=%s max_links=%d)",
			proto, ln.Addr(), cfg.Server, cfg.Transport, cfg.UDP, cfg.MaxLinks)

		if cfg.systemProxyEnabled() {
			reqMode, _ := sysproxy.ParseMode(cfg.SystemProxyMode)
			effMode := resolveEffectiveSysProxyMode(proto, reqMode)
			_, _, localHP, addrErr := sysproxy.ResolveLoopbackAddress(ln.Addr().String())
			if addrErr == nil {
				mgr, merr := sysproxy.New(sysproxy.Config{
					Address: ln.Addr().String(),
					Mode:    effMode,
					Bypass:  cfg.SystemProxyBypass,
				})
				if merr != nil {
					if errors.Is(merr, sysproxy.ErrUnsupported) {
						log.Printf("System proxy unavailable on this environment (%v); proxy remains active on %s", merr, localHP)
						log.Printf("Shell proxy hint: %s", sysproxy.ShellEnvHint(localHP, effMode))
					} else {
						log.Printf("Warning: could not initialize system proxy: %v", merr)
					}
				} else {
					st, serr := mgr.Enable()
					if serr != nil {
						log.Printf("Warning: could not enable system proxy (%v); proxy remains active on %s", serr, localHP)
						log.Printf("Shell proxy hint: %s", sysproxy.ShellEnvHint(localHP, effMode))
					} else {
						sysProxyMgr = mgr
						sysProxyState = st
						log.Printf("System proxy enabled (%s/%s): %s", st.Platform, st.Backend, st.Summary)
					}
				}
			}
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer ln.Close()
			errCh <- mixed.Serve(runCtx, ln)
		}()
	}

	for _, fwd := range cfg.Forwards {
		spec := fwd
		if spec.UDP {
			log.Printf("OProto UDP forward %s -> %s", spec.Listen, spec.Target)
			wg.Add(1)
			go func() {
				defer wg.Done()
				errCh <- proxy.ForwardUDP(runCtx, spec.Listen, tr, spec.Target, udpIdle)
			}()
		} else {
			ln, err := net.Listen("tcp", spec.Listen)
			if err != nil {
				runCancel()
				wg.Wait()
				return err
			}
			log.Printf("OProto TCP forward %s -> %s", ln.Addr(), spec.Target)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer ln.Close()
				errCh <- proxy.ForwardTCP(runCtx, ln, tr, spec.Target, cfg.MaxConnections)
			}()
		}
	}

	if cfg.StatsListen != "" {
		if err := startStatsHTTP(runCtx, cfg.StatsListen, func() any {
			out := map[string]any{
				"version":      Version,
				"outbound":     tr.Snapshot(),
				"system_proxy": sysProxyState,
			}
			if mixed != nil {
				out["proxy"] = mixed.Stats()
			}
			return out
		}); err != nil {
			runCancel()
			wg.Wait()
			return err
		}
	}

	select {
	case <-ctx.Done():
		runCancel()
		wg.Wait()
		return nil
	case err := <-errCh:
		runCancel()
		wg.Wait()
		return err
	}
}

func runConnectivityTest(ctx context.Context, tr *ClientTransport, targetURL string) error {
	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				return tr.OpenStream(dctx, addr)
			},
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}
	req, err := http.NewRequestWithContext(testCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return fmt.Errorf("invalid test URL %q: %w", targetURL, err)
	}
	req.Header.Set("User-Agent", "OProto/"+Version)

	start := time.Now()
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("connectivity test to %s failed: %w", targetURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	rtt := time.Since(start).Round(time.Millisecond)
	snap := tr.Snapshot()
	log.Printf("Connectivity test OK: %s -> HTTP %d in %s (transport=%s udp=%s active_links=%d)",
		targetURL, resp.StatusCode, rtt, snap.Transport, snap.NativeUDPState, snap.ActiveLinks)
	return nil
}

func runBenchmark(ctx context.Context, tr *ClientTransport, target string, bytesPerStream int64, streams int) error {
	if streams <= 0 {
		streams = 1
	}
	if bytesPerStream <= 0 {
		bytesPerStream = 64 << 20
	}
	payload := make([]byte, 64<<10)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	start := time.Now()
	var (
		totalSent atomic.Int64
		totalRecv atomic.Int64
		firstErr  atomic.Value
		wg        sync.WaitGroup
	)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := tr.OpenStream(ctx, target)
			if err != nil {
				firstErr.CompareAndSwap(nil, err)
				return
			}
			defer c.Close()

			var rwg sync.WaitGroup
			rwg.Add(1)
			go func() {
				defer rwg.Done()
				buf := make([]byte, 64<<10)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						totalRecv.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}()

			rem := bytesPerStream
			for rem > 0 {
				chunk := payload
				if int64(len(chunk)) > rem {
					chunk = payload[:rem]
				}
				n, werr := c.Write(chunk)
				totalSent.Add(int64(n))
				rem -= int64(n)
				if werr != nil {
					firstErr.CompareAndSwap(nil, werr)
					return
				}
			}
			if half, ok := c.(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
			}
			rwg.Wait()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if v := firstErr.Load(); v != nil {
		return v.(error)
	}
	sent := totalSent.Load()
	recv := totalRecv.Load()
	mbpsUp := float64(sent) * 8 / elapsed.Seconds() / 1e6
	mbpsDown := float64(recv) * 8 / elapsed.Seconds() / 1e6
	log.Printf("Benchmark finished in %s (%d streams): up=%.1f MiB (%.1f Mbps), down=%.1f MiB (%.1f Mbps)",
		elapsed.Round(time.Millisecond), streams,
		float64(sent)/(1<<20), mbpsUp,
		float64(recv)/(1<<20), mbpsDown)
	return nil
}
