// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin

package sysproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cmdRunner interface {
	Run(name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.String(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, msg)
		}
		return stdout.String(), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}

type darwinProxyEntry struct {
	Enabled bool
	Server  string
	Port    int
}

type darwinServiceSnapshot struct {
	Service string
	SOCKS   darwinProxyEntry
	Web     darwinProxyEntry
	Secure  darwinProxyEntry
	Bypass  []string
}

type darwinServiceInfo struct {
	Name   string
	Device string
}

type darwinManager struct {
	runner      cmdRunner
	activeDevs  func() map[string]bool
	host        string
	port        int
	hostPort    string
	cfg         Config
	mu          sync.Mutex
	enabled     bool
	snapshots   []darwinServiceSnapshot
	activeNames []string
}

func newPlatformManager(host string, port int, hostPort string, cfg Config) (Manager, error) {
	if _, err := exec.LookPath("networksetup"); err != nil {
		return nil, fmt.Errorf("%w: networksetup not found", ErrUnsupported)
	}
	return &darwinManager{
		runner:     execRunner{},
		activeDevs: activeNetworkDevices,
		host:       host,
		port:       port,
		hostPort:   hostPort,
		cfg:        cfg,
	}, nil
}

func clearPlatformProxy() error {
	if _, err := exec.LookPath("networksetup"); err != nil {
		return fmt.Errorf("%w: networksetup not found", ErrUnsupported)
	}
	m := &darwinManager{
		runner:     execRunner{},
		activeDevs: activeNetworkDevices,
	}
	services, err := m.discoverTargetServices()
	if err != nil {
		return err
	}
	var firstErr error
	for _, svc := range services {
		for _, flag := range []string{"-setsocksfirewallproxystate", "-setwebproxystate", "-setsecurewebproxystate"} {
			if _, rerr := m.runner.Run("networksetup", flag, svc, "off"); rerr != nil && firstErr == nil {
				firstErr = rerr
			}
		}
	}
	return firstErr
}

func queryPlatformStatus() (Status, error) {
	if _, err := exec.LookPath("networksetup"); err != nil {
		return Status{Platform: "darwin", Backend: "networksetup"}, fmt.Errorf("%w: networksetup not found", ErrUnsupported)
	}
	m := &darwinManager{
		runner:     execRunner{},
		activeDevs: activeNetworkDevices,
	}
	return m.Status()
}

func (m *darwinManager) Enable() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.enabled {
		return m.statusLocked(), nil
	}

	services, err := m.discoverTargetServices()
	if err != nil {
		return Status{}, err
	}
	if len(services) == 0 {
		return Status{}, errors.New("no active macOS network services found")
	}

	snapshots := make([]darwinServiceSnapshot, 0, len(services))
	for _, svc := range services {
		snap, err := m.snapshotService(svc)
		if err != nil {
			return Status{}, fmt.Errorf("snapshot macOS service %q: %w", svc, err)
		}
		snapshots = append(snapshots, snap)
	}

	applied := make([]darwinServiceSnapshot, 0, len(snapshots))
	portStr := strconv.Itoa(m.port)
	for _, snap := range snapshots {
		if err := m.applyService(snap.Service, portStr); err != nil {
			// Roll back already-modified services cleanly.
			_ = m.restoreService(snap)
			for i := len(applied) - 1; i >= 0; i-- {
				_ = m.restoreService(applied[i])
			}
			return Status{}, fmt.Errorf("configure macOS service %q: %w", snap.Service, err)
		}
		applied = append(applied, snap)
	}

	m.snapshots = applied
	m.activeNames = services
	m.enabled = true
	return m.statusLocked(), nil
}

func (m *darwinManager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled && len(m.snapshots) == 0 {
		return nil
	}
	var firstErr error
	for i := len(m.snapshots) - 1; i >= 0; i-- {
		if err := m.restoreService(m.snapshots[i]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	m.snapshots = nil
	m.activeNames = nil
	m.enabled = false
	return firstErr
}

func (m *darwinManager) Status() (Status, error) {
	m.mu.Lock()
	if m.enabled {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, nil
	}
	m.mu.Unlock()

	services, err := m.discoverTargetServices()
	if err != nil {
		return Status{Platform: "darwin", Backend: "networksetup"}, err
	}
	var parts []string
	anyEnabled := false
	for _, svc := range services {
		snap, serr := m.snapshotService(svc)
		if serr != nil {
			continue
		}
		var flags []string
		if snap.SOCKS.Enabled {
			anyEnabled = true
			flags = append(flags, fmt.Sprintf("SOCKS5=%s:%d", snap.SOCKS.Server, snap.SOCKS.Port))
		}
		if snap.Web.Enabled {
			anyEnabled = true
			flags = append(flags, fmt.Sprintf("HTTP=%s:%d", snap.Web.Server, snap.Web.Port))
		}
		if snap.Secure.Enabled {
			anyEnabled = true
			flags = append(flags, fmt.Sprintf("HTTPS=%s:%d", snap.Secure.Server, snap.Secure.Port))
		}
		if len(flags) > 0 {
			parts = append(parts, fmt.Sprintf("%s (%s)", svc, strings.Join(flags, ", ")))
		}
	}
	summary := "disabled"
	if len(parts) > 0 {
		summary = strings.Join(parts, "; ")
	}
	return Status{
		Platform: "darwin",
		Backend:  "networksetup",
		Enabled:  anyEnabled,
		Services: services,
		Summary:  summary,
	}, nil
}

func (m *darwinManager) statusLocked() Status {
	protoDesc := "SOCKS5 + HTTP/HTTPS"
	switch m.cfg.Mode {
	case ModeSOCKS5:
		protoDesc = "SOCKS5"
	case ModeHTTP:
		protoDesc = "HTTP/HTTPS"
	}
	return Status{
		Platform: "darwin",
		Backend:  "networksetup",
		Enabled:  m.enabled,
		Mode:     m.cfg.Mode,
		Address:  m.hostPort,
		Services: append([]string(nil), m.activeNames...),
		Summary:  fmt.Sprintf("%s -> %s on [%s]", protoDesc, m.hostPort, strings.Join(m.activeNames, ", ")),
	}
}

func (m *darwinManager) applyService(svc, portStr string) error {
	setSOCKS := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeSOCKS5
	setHTTP := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeHTTP

	if setSOCKS {
		if _, err := m.runner.Run("networksetup", "-setsocksfirewallproxy", svc, m.host, portStr); err != nil {
			return err
		}
		if _, err := m.runner.Run("networksetup", "-setsocksfirewallproxystate", svc, "on"); err != nil {
			return err
		}
	}
	if setHTTP {
		if _, err := m.runner.Run("networksetup", "-setwebproxy", svc, m.host, portStr); err != nil {
			return err
		}
		if _, err := m.runner.Run("networksetup", "-setwebproxystate", svc, "on"); err != nil {
			return err
		}
		if _, err := m.runner.Run("networksetup", "-setsecurewebproxy", svc, m.host, portStr); err != nil {
			return err
		}
		if _, err := m.runner.Run("networksetup", "-setsecurewebproxystate", svc, "on"); err != nil {
			return err
		}
	}
	if len(m.cfg.Bypass) > 0 {
		args := append([]string{"-setproxybypassdomains", svc}, m.cfg.Bypass...)
		if _, err := m.runner.Run("networksetup", args...); err != nil {
			return err
		}
	}
	return nil
}

func (m *darwinManager) snapshotService(svc string) (darwinServiceSnapshot, error) {
	socksOut, err := m.runner.Run("networksetup", "-getsocksfirewallproxy", svc)
	if err != nil {
		return darwinServiceSnapshot{}, err
	}
	webOut, err := m.runner.Run("networksetup", "-getwebproxy", svc)
	if err != nil {
		return darwinServiceSnapshot{}, err
	}
	secOut, err := m.runner.Run("networksetup", "-getsecurewebproxy", svc)
	if err != nil {
		return darwinServiceSnapshot{}, err
	}
	bypassOut, err := m.runner.Run("networksetup", "-getproxybypassdomains", svc)
	if err != nil {
		return darwinServiceSnapshot{}, err
	}
	return darwinServiceSnapshot{
		Service: svc,
		SOCKS:   parseDarwinProxyEntry(socksOut),
		Web:     parseDarwinProxyEntry(webOut),
		Secure:  parseDarwinProxyEntry(secOut),
		Bypass:  parseDarwinBypassDomains(bypassOut),
	}, nil
}

func (m *darwinManager) restoreService(snap darwinServiceSnapshot) error {
	var firstErr error
	restoreEntry := func(setCmd, stateCmd string, entry darwinProxyEntry) {
		if entry.Enabled && entry.Server != "" && entry.Port > 0 {
			if _, err := m.runner.Run("networksetup", setCmd, snap.Service, entry.Server, strconv.Itoa(entry.Port)); err != nil && firstErr == nil {
				firstErr = err
			}
			if _, err := m.runner.Run("networksetup", stateCmd, snap.Service, "on"); err != nil && firstErr == nil {
				firstErr = err
			}
			return
		}
		if _, err := m.runner.Run("networksetup", stateCmd, snap.Service, "off"); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	setSOCKS := m.cfg.Mode == "" || m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeSOCKS5
	setHTTP := m.cfg.Mode == "" || m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeHTTP
	if setSOCKS {
		restoreEntry("-setsocksfirewallproxy", "-setsocksfirewallproxystate", snap.SOCKS)
	}
	if setHTTP {
		restoreEntry("-setwebproxy", "-setwebproxystate", snap.Web)
		restoreEntry("-setsecurewebproxy", "-setsecurewebproxystate", snap.Secure)
	}

	if len(snap.Bypass) == 0 {
		if _, err := m.runner.Run("networksetup", "-setproxybypassdomains", snap.Service, "Empty"); err != nil && firstErr == nil {
			firstErr = err
		}
	} else {
		args := append([]string{"-setproxybypassdomains", snap.Service}, snap.Bypass...)
		if _, err := m.runner.Run("networksetup", args...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *darwinManager) discoverTargetServices() ([]string, error) {
	orderOut, err := m.runner.Run("networksetup", "-listnetworkserviceorder")
	if err != nil {
		return nil, err
	}
	allServices := parseDarwinServiceOrder(orderOut)
	if len(allServices) == 0 {
		return nil, nil
	}

	defaultDev := ""
	if out, rerr := m.runner.Run("route", "-n", "get", "default"); rerr == nil {
		defaultDev = parseDarwinRouteInterface(out)
	}
	if defaultDev == "" {
		if out, rerr := m.runner.Run("route", "-n", "get", "-inet6", "default"); rerr == nil {
			defaultDev = parseDarwinRouteInterface(out)
		}
	}

	var active map[string]bool
	if m.activeDevs != nil {
		active = m.activeDevs()
	}

	var result []string
	seen := make(map[string]struct{})
	add := func(name string) {
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		result = append(result, name)
	}

	// 1. Default route service first.
	if defaultDev != "" {
		for _, svc := range allServices {
			if svc.Device == defaultDev {
				add(svc.Name)
			}
		}
	}
	// 2. Other active physical en* services (e.g., Wi-Fi alongside Ethernet).
	for _, svc := range allServices {
		if svc.Device != "" && strings.HasPrefix(svc.Device, "en") && active[svc.Device] {
			add(svc.Name)
		}
	}
	if len(result) > 0 {
		return result, nil
	}
	// 3. Offline fallback: enabled en* services.
	for _, svc := range allServices {
		if svc.Device != "" && strings.HasPrefix(svc.Device, "en") {
			add(svc.Name)
		}
	}
	return result, nil
}

var (
	reServiceHeader = regexp.MustCompile(`^\((\d+|\*)\)\s+(.+)$`)
	reServiceDetail = regexp.MustCompile(`^\(Hardware Port:.*,\s*Device:\s*([^)]*)\)$`)
)

func parseDarwinServiceOrder(out string) []darwinServiceInfo {
	var services []darwinServiceInfo
	var currentName string
	currentDisabled := false
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if match := reServiceHeader.FindStringSubmatch(line); match != nil {
			currentDisabled = match[1] == "*"
			currentName = strings.TrimSpace(match[2])
			continue
		}
		if match := reServiceDetail.FindStringSubmatch(line); match != nil && currentName != "" {
			if !currentDisabled {
				services = append(services, darwinServiceInfo{
					Name:   currentName,
					Device: strings.TrimSpace(match[1]),
				})
			}
			currentName = ""
			currentDisabled = false
		}
	}
	return services
}

func parseDarwinRouteInterface(out string) string {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return ""
}

func parseDarwinProxyEntry(out string) darwinProxyEntry {
	var entry darwinProxyEntry
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Enabled":
			entry.Enabled = strings.EqualFold(v, "Yes")
		case "Server":
			entry.Server = v
		case "Port":
			if p, err := strconv.Atoi(v); err == nil {
				entry.Port = p
			}
		}
	}
	return entry
}

func parseDarwinBypassDomains(out string) []string {
	var domains []string
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "There aren't any Bypass Domains") {
			continue
		}
		domains = append(domains, line)
	}
	return domains
}

func activeNetworkDevices() map[string]bool {
	out := make(map[string]bool)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			out[iface.Name] = true
			break
		}
	}
	return out
}
