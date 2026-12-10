// SPDX-License-Identifier: GPL-3.0-or-later

package sysproxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
)

// ErrUnsupported indicates that the current OS or desktop environment has no
// supported system proxy configuration backend (for example headless Linux).
var ErrUnsupported = errors.New("system proxy is not supported in this environment")

// Mode selects which OS system proxy protocols are configured.
type Mode string

const (
	// ModeAuto configures SOCKS5 alongside HTTP/HTTPS when supported by the OS,
	// giving both SOCKS5-aware apps and WinINET/HTTP-only apps seamless coverage
	// over OProto's single-port Mixed proxy listener.
	ModeAuto Mode = "auto"
	// ModeSOCKS5 configures strictly the OS SOCKS5 proxy setting.
	ModeSOCKS5 Mode = "socks5"
	// ModeHTTP configures strictly the OS HTTP/HTTPS proxy setting.
	ModeHTTP Mode = "http"
)

// ParseMode validates and normalizes a system proxy mode string.
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "mixed":
		return ModeAuto, nil
	case "socks", "socks5":
		return ModeSOCKS5, nil
	case "http", "https":
		return ModeHTTP, nil
	default:
		return "", fmt.Errorf("invalid system proxy mode %q (expected auto, socks5, or http)", raw)
	}
}

// Config configures a cross-OS system proxy session.
type Config struct {
	Address string   // Bound listener address (e.g. "127.0.0.1:1080" or "[::1]:1080")
	Mode    Mode     // auto (default), socks5, or http
	Bypass  []string // Optional bypass hosts/CIDRs; defaults to DefaultBypass()
}

// Status describes the active or queried OS system proxy state.
type Status struct {
	Platform string   `json:"platform"`
	Backend  string   `json:"backend"`
	Enabled  bool     `json:"enabled"`
	Mode     Mode     `json:"mode,omitempty"`
	Address  string   `json:"address,omitempty"`
	Services []string `json:"services,omitempty"`
	Summary  string   `json:"summary"`
}

// Manager applies OS system proxy settings and restores the exact prior state
// on Disable.
type Manager interface {
	Enable() (Status, error)
	Disable() error
	Status() (Status, error)
}

// DefaultBypass returns standard loopback, link-local, and RFC1918 LAN bypass
// patterns so local services keep working directly while system proxy is active.
func DefaultBypass() []string {
	return []string{
		"localhost",
		"127.0.0.1",
		"127.0.0.0/8",
		"::1",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"*.local",
	}
}

// NormalizeBypass trims, deduplicates, and defaults bypass patterns.
func NormalizeBypass(raw []string) []string {
	if len(raw) == 0 {
		return DefaultBypass()
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return DefaultBypass()
	}
	return out
}

// ResolveLoopbackAddress normalizes a bound listener address into a routable
// local client address suitable for OS system proxy settings.
// Unspecified bind hosts ("", "0.0.0.0", "::") are mapped to loopback ("127.0.0.1" / "::1").
func ResolveLoopbackAddress(listenAddr string) (host string, port int, hostPort string, err error) {
	raw := strings.TrimSpace(listenAddr)
	if raw == "" {
		return "", 0, "", errors.New("empty proxy listen address")
	}
	h, pStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, "", fmt.Errorf("invalid proxy listen address %q: %w", listenAddr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, "", fmt.Errorf("invalid proxy listen port %q", pStr)
	}
	h = strings.TrimSpace(h)
	switch h {
	case "", "0.0.0.0":
		h = "127.0.0.1"
	case "::", "0:0:0:0:0:0:0:0":
		h = "::1"
	default:
		if ip, parseErr := netip.ParseAddr(h); parseErr == nil {
			ip = ip.Unmap()
			if ip.IsUnspecified() {
				if ip.Is6() {
					h = "::1"
				} else {
					h = "127.0.0.1"
				}
			} else {
				h = ip.String()
			}
		}
	}
	return h, p, net.JoinHostPort(h, strconv.Itoa(p)), nil
}

// FormatWindowsProxyServer formats a WinINET ProxyServer string for the given mode.
func FormatWindowsProxyServer(hostPort string, mode Mode) string {
	switch mode {
	case ModeSOCKS5:
		return "socks=" + hostPort
	case ModeHTTP:
		return hostPort
	default:
		return fmt.Sprintf("http=%s;https=%s;socks=%s", hostPort, hostPort, hostPort)
	}
}

// FormatWindowsBypass converts standard bypass hosts/CIDRs into semicolon-separated
// WinINET ProxyOverride wildcards and appends <local>.
func FormatWindowsBypass(bypass []string) string {
	seen := make(map[string]struct{}, len(bypass)+4)
	var out []string
	add := func(s string) {
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	for _, entry := range NormalizeBypass(bypass) {
		switch strings.ToLower(entry) {
		case "127.0.0.0/8":
			add("127.*")
		case "10.0.0.0/8":
			add("10.*")
		case "172.16.0.0/12":
			for second := 16; second <= 31; second++ {
				add(fmt.Sprintf("172.%d.*", second))
			}
		case "192.168.0.0/16":
			add("192.168.*")
		case "169.254.0.0/16":
			add("169.254.*")
		case "::1":
			add("[::1]")
		default:
			add(entry)
		}
	}
	add("<local>")
	return strings.Join(out, ";")
}

// ShellEnvHint returns copy-pasteable shell environment exports for terminal
// tools or headless environments without a desktop proxy daemon.
func ShellEnvHint(hostPort string, mode Mode) string {
	if runtime.GOOS == "windows" {
		switch mode {
		case ModeSOCKS5:
			return fmt.Sprintf("$env:ALL_PROXY='socks5h://%s'", hostPort)
		case ModeHTTP:
			return fmt.Sprintf("$env:HTTP_PROXY='http://%s'; $env:HTTPS_PROXY='http://%s'", hostPort, hostPort)
		default:
			return fmt.Sprintf("$env:ALL_PROXY='socks5h://%s'; $env:HTTP_PROXY='http://%s'; $env:HTTPS_PROXY='http://%s'", hostPort, hostPort, hostPort)
		}
	}
	switch mode {
	case ModeSOCKS5:
		return fmt.Sprintf("export ALL_PROXY=socks5h://%s", hostPort)
	case ModeHTTP:
		return fmt.Sprintf("export HTTP_PROXY=http://%s HTTPS_PROXY=http://%s", hostPort, hostPort)
	default:
		return fmt.Sprintf("export ALL_PROXY=socks5h://%s HTTP_PROXY=http://%s HTTPS_PROXY=http://%s", hostPort, hostPort, hostPort)
	}
}

// New constructs a platform-specific system proxy Manager for cfg.
func New(cfg Config) (Manager, error) {
	mode, err := ParseMode(string(cfg.Mode))
	if err != nil {
		return nil, err
	}
	host, port, hostPort, err := ResolveLoopbackAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	cfg.Mode = mode
	cfg.Address = hostPort
	cfg.Bypass = NormalizeBypass(cfg.Bypass)
	return newPlatformManager(host, port, hostPort, cfg)
}

// Clear disables OS system proxy settings statelessly (useful for cleanup after
// an abrupt kill or manual reset).
func Clear() error {
	return clearPlatformProxy()
}

// CurrentStatus reads the current OS system proxy configuration.
func CurrentStatus() (Status, error) {
	return queryPlatformStatus()
}
