// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux || freebsd || openbsd || netbsd || dragonfly

package sysproxy

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type unixCmdRunner interface {
	LookPath(file string) (string, error)
	Run(name string, args ...string) (string, error)
}

type unixExecRunner struct {
	dropUID uint32
	dropGID uint32
	dropEnv []string
	doDrop  bool
}

func newUnixExecRunner() *unixExecRunner {
	r := &unixExecRunner{}
	if os.Geteuid() == 0 {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
			if u, err := user.Lookup(sudoUser); err == nil {
				uid, uerr := strconv.ParseUint(u.Uid, 10, 32)
				gid, gerr := strconv.ParseUint(u.Gid, 10, 32)
				if uerr == nil && gerr == nil {
					r.dropUID = uint32(uid)
					r.dropGID = uint32(gid)
					r.doDrop = true
					r.dropEnv = buildDesktopUserEnv(u)
				}
			}
		}
	}
	return r
}

func buildDesktopUserEnv(u *user.User) []string {
	env := os.Environ()
	filtered := make([]string, 0, len(env)+4)
	hasXDG := false
	hasDBus := false
	for _, kv := range env {
		switch {
		case strings.HasPrefix(kv, "HOME="), strings.HasPrefix(kv, "USER="), strings.HasPrefix(kv, "LOGNAME="):
			continue
		case strings.HasPrefix(kv, "XDG_RUNTIME_DIR="):
			hasXDG = true
		case strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS="):
			hasDBus = true
		}
		filtered = append(filtered, kv)
	}
	filtered = append(filtered,
		"HOME="+u.HomeDir,
		"USER="+u.Username,
		"LOGNAME="+u.Username,
	)
	runtimeDir := "/run/user/" + u.Uid
	if !hasXDG {
		if st, err := os.Stat(runtimeDir); err == nil && st.IsDir() {
			filtered = append(filtered, "XDG_RUNTIME_DIR="+runtimeDir)
		}
	}
	if !hasDBus {
		busPath := runtimeDir + "/bus"
		if _, err := os.Stat(busPath); err == nil {
			filtered = append(filtered, "DBUS_SESSION_BUS_ADDRESS=unix:path="+busPath)
		}
	}
	return filtered
}

func (r *unixExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (r *unixExecRunner) Run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if r.doDrop {
		cmd.Env = r.dropEnv
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: r.dropUID,
				Gid: r.dropGID,
			},
		}
	}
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

type gnomeSnapshot struct {
	mode            string
	useSameProxy    string
	ignoreHosts     string
	socksHost       string
	socksPort       string
	httpHost        string
	httpPort        string
	hasHTTPEnabled  bool
	httpEnabled     string
	httpsHost       string
	httpsPort       string
}

type kdeSnapshot struct {
	proxyType  string
	authMode   string
	socksProxy string
	httpProxy  string
	httpsProxy string
	noProxyFor string
}

type unixManager struct {
	runner         unixCmdRunner
	host           string
	port           int
	hostPort       string
	cfg            Config
	hasGSettings   bool
	hasHTTPEnabled bool
	kWriteCmd      string
	kReadCmd       string
	mu             sync.Mutex
	enabled        bool
	gnomeSnap      *gnomeSnapshot
	kdeSnap        *kdeSnapshot
}

func newPlatformManager(host string, port int, hostPort string, cfg Config) (Manager, error) {
	return newUnixManagerWithRunner(newUnixExecRunner(), host, port, hostPort, cfg)
}

func newUnixManagerWithRunner(runner unixCmdRunner, host string, port int, hostPort string, cfg Config) (*unixManager, error) {
	m := &unixManager{
		runner:   runner,
		host:     host,
		port:     port,
		hostPort: hostPort,
		cfg:      cfg,
	}
	m.detectBackends()
	if !m.hasGSettings && m.kWriteCmd == "" {
		return nil, fmt.Errorf("%w: neither GNOME gsettings (org.gnome.system.proxy) nor KDE kwriteconfig found", ErrUnsupported)
	}
	return m, nil
}

func (m *unixManager) detectBackends() {
	if _, err := m.runner.LookPath("gsettings"); err == nil {
		if out, rerr := m.runner.Run("gsettings", "list-schemas"); rerr == nil && hasLine(out, "org.gnome.system.proxy") {
			// Also verify session dconf/gsettings read works (fails on headless SSH without D-Bus).
			if _, gerr := m.runner.Run("gsettings", "get", "org.gnome.system.proxy", "mode"); gerr == nil {
				m.hasGSettings = true
				if keys, kerr := m.runner.Run("gsettings", "list-keys", "org.gnome.system.proxy.http"); kerr == nil && hasLine(keys, "enabled") {
					m.hasHTTPEnabled = true
				}
			}
		}
	}
	for _, pair := range [][2]string{
		{"kwriteconfig6", "kreadconfig6"},
		{"kwriteconfig5", "kreadconfig5"},
	} {
		if _, err := m.runner.LookPath(pair[0]); err == nil {
			m.kWriteCmd = pair[0]
			if _, rerr := m.runner.LookPath(pair[1]); rerr == nil {
				m.kReadCmd = pair[1]
			}
			break
		}
	}
}

func clearPlatformProxy() error {
	m, err := newUnixManagerWithRunner(newUnixExecRunner(), "127.0.0.1", 1080, "127.0.0.1:1080", Config{Mode: ModeAuto})
	if err != nil {
		return err
	}
	var firstErr error
	if m.hasGSettings {
		if _, rerr := m.runner.Run("gsettings", "set", "org.gnome.system.proxy", "mode", "none"); rerr != nil {
			firstErr = rerr
		}
	}
	if m.kWriteCmd != "" {
		if _, rerr := m.runner.Run(m.kWriteCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"); rerr != nil && firstErr == nil {
			firstErr = rerr
		}
		m.notifyKDE()
	}
	return firstErr
}

func queryPlatformStatus() (Status, error) {
	m, err := newUnixManagerWithRunner(newUnixExecRunner(), "127.0.0.1", 1080, "127.0.0.1:1080", Config{Mode: ModeAuto})
	if err != nil {
		return Status{Platform: runtime.GOOS, Backend: "none"}, err
	}
	return m.Status()
}

func (m *unixManager) Enable() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.enabled {
		return m.statusLocked(), nil
	}

	var gnomeSnap *gnomeSnapshot
	if m.hasGSettings {
		snap, err := m.snapshotGnome()
		if err != nil {
			return Status{}, fmt.Errorf("snapshot GNOME proxy: %w", err)
		}
		gnomeSnap = &snap
	}

	var kdeSnap *kdeSnapshot
	if m.kWriteCmd != "" {
		snap := m.snapshotKDE()
		kdeSnap = &snap
	}

	if gnomeSnap != nil {
		if err := m.applyGnome(); err != nil {
			_ = m.restoreGnome(gnomeSnap)
			return Status{}, fmt.Errorf("apply GNOME system proxy: %w", err)
		}
	}
	if kdeSnap != nil {
		if err := m.applyKDE(); err != nil {
			_ = m.restoreKDE(kdeSnap)
			if gnomeSnap != nil {
				_ = m.restoreGnome(gnomeSnap)
			}
			return Status{}, fmt.Errorf("apply KDE system proxy: %w", err)
		}
	}

	m.gnomeSnap = gnomeSnap
	m.kdeSnap = kdeSnap
	m.enabled = true
	return m.statusLocked(), nil
}

func (m *unixManager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled && m.gnomeSnap == nil && m.kdeSnap == nil {
		return nil
	}
	var firstErr error
	if m.gnomeSnap != nil {
		if err := m.restoreGnome(m.gnomeSnap); err != nil && firstErr == nil {
			firstErr = err
		}
		m.gnomeSnap = nil
	}
	if m.kdeSnap != nil {
		if err := m.restoreKDE(m.kdeSnap); err != nil && firstErr == nil {
			firstErr = err
		}
		m.kdeSnap = nil
	}
	m.enabled = false
	return firstErr
}

func (m *unixManager) Status() (Status, error) {
	m.mu.Lock()
	if m.enabled {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, nil
	}
	m.mu.Unlock()

	var parts []string
	anyEnabled := false
	if m.hasGSettings {
		if modeOut, err := m.runner.Run("gsettings", "get", "org.gnome.system.proxy", "mode"); err == nil {
			modeVal := strings.Trim(strings.TrimSpace(modeOut), "'\"")
			if modeVal == "manual" {
				anyEnabled = true
				sh, _ := m.runner.Run("gsettings", "get", "org.gnome.system.proxy.socks", "host")
				sp, _ := m.runner.Run("gsettings", "get", "org.gnome.system.proxy.socks", "port")
				parts = append(parts, fmt.Sprintf("GNOME(manual, socks=%s:%s)", strings.Trim(strings.TrimSpace(sh), "'\""), strings.TrimSpace(sp)))
			} else {
				parts = append(parts, fmt.Sprintf("GNOME(%s)", modeVal))
			}
		}
	}
	if m.kWriteCmd != "" && m.kReadCmd != "" {
		if pt, err := m.runner.Run(m.kReadCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType"); err == nil {
			ptVal := strings.TrimSpace(pt)
			if ptVal == "1" {
				anyEnabled = true
				sp, _ := m.runner.Run(m.kReadCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy")
				parts = append(parts, fmt.Sprintf("KDE(manual, socks=%s)", strings.TrimSpace(sp)))
			} else {
				parts = append(parts, "KDE(disabled)")
			}
		}
	}
	summary := "disabled"
	if len(parts) > 0 {
		summary = strings.Join(parts, "; ")
	}
	return Status{
		Platform: runtime.GOOS,
		Backend:  m.backendLabel(),
		Enabled:  anyEnabled,
		Summary:  summary,
	}, nil
}

func (m *unixManager) backendLabel() string {
	var b []string
	if m.hasGSettings {
		b = append(b, "gsettings")
	}
	if m.kWriteCmd != "" {
		b = append(b, m.kWriteCmd)
	}
	if len(b) == 0 {
		return "none"
	}
	return strings.Join(b, "+")
}

func (m *unixManager) statusLocked() Status {
	protoDesc := "SOCKS5 + HTTP/HTTPS"
	switch m.cfg.Mode {
	case ModeSOCKS5:
		protoDesc = "SOCKS5"
	case ModeHTTP:
		protoDesc = "HTTP/HTTPS"
	}
	return Status{
		Platform: runtime.GOOS,
		Backend:  m.backendLabel(),
		Enabled:  m.enabled,
		Mode:     m.cfg.Mode,
		Address:  m.hostPort,
		Summary:  fmt.Sprintf("%s -> %s via %s", protoDesc, m.hostPort, m.backendLabel()),
	}
}

func (m *unixManager) snapshotGnome() (gnomeSnapshot, error) {
	get := func(schema, key string) (string, error) {
		out, err := m.runner.Run("gsettings", "get", schema, key)
		return strings.TrimSpace(out), err
	}
	var s gnomeSnapshot
	var err error
	if s.mode, err = get("org.gnome.system.proxy", "mode"); err != nil {
		return s, err
	}
	s.useSameProxy, _ = get("org.gnome.system.proxy", "use-same-proxy")
	s.ignoreHosts, _ = get("org.gnome.system.proxy", "ignore-hosts")
	s.socksHost, _ = get("org.gnome.system.proxy.socks", "host")
	s.socksPort, _ = get("org.gnome.system.proxy.socks", "port")
	s.httpHost, _ = get("org.gnome.system.proxy.http", "host")
	s.httpPort, _ = get("org.gnome.system.proxy.http", "port")
	if m.hasHTTPEnabled {
		if v, gerr := get("org.gnome.system.proxy.http", "enabled"); gerr == nil {
			s.hasHTTPEnabled = true
			s.httpEnabled = v
		}
	}
	s.httpsHost, _ = get("org.gnome.system.proxy.https", "host")
	s.httpsPort, _ = get("org.gnome.system.proxy.https", "port")
	return s, nil
}

func (m *unixManager) applyGnome() error {
	set := func(schema, key, value string) error {
		_, err := m.runner.Run("gsettings", "set", schema, key, value)
		return err
	}
	portStr := strconv.Itoa(m.port)
	setSOCKS := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeSOCKS5
	setHTTP := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeHTTP

	if setSOCKS {
		if err := set("org.gnome.system.proxy.socks", "host", formatGVariantString(m.host)); err != nil {
			return err
		}
		if err := set("org.gnome.system.proxy.socks", "port", portStr); err != nil {
			return err
		}
	} else {
		_ = set("org.gnome.system.proxy.socks", "host", "''")
		_ = set("org.gnome.system.proxy.socks", "port", "0")
	}

	if setHTTP {
		if m.hasHTTPEnabled {
			_ = set("org.gnome.system.proxy.http", "enabled", "true")
		}
		if err := set("org.gnome.system.proxy.http", "host", formatGVariantString(m.host)); err != nil {
			return err
		}
		if err := set("org.gnome.system.proxy.http", "port", portStr); err != nil {
			return err
		}
		if err := set("org.gnome.system.proxy.https", "host", formatGVariantString(m.host)); err != nil {
			return err
		}
		if err := set("org.gnome.system.proxy.https", "port", portStr); err != nil {
			return err
		}
	} else {
		if m.hasHTTPEnabled {
			_ = set("org.gnome.system.proxy.http", "enabled", "false")
		}
		_ = set("org.gnome.system.proxy.http", "host", "''")
		_ = set("org.gnome.system.proxy.http", "port", "0")
		_ = set("org.gnome.system.proxy.https", "host", "''")
		_ = set("org.gnome.system.proxy.https", "port", "0")
	}

	if err := set("org.gnome.system.proxy", "use-same-proxy", "false"); err != nil {
		return err
	}
	if err := set("org.gnome.system.proxy", "ignore-hosts", formatGVariantStringArray(m.cfg.Bypass)); err != nil {
		return err
	}
	return set("org.gnome.system.proxy", "mode", "'manual'")
}

func (m *unixManager) restoreGnome(s *gnomeSnapshot) error {
	var firstErr error
	set := func(schema, key, val string) {
		if val == "" {
			return
		}
		if _, err := m.runner.Run("gsettings", "set", schema, key, val); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	set("org.gnome.system.proxy.socks", "host", s.socksHost)
	set("org.gnome.system.proxy.socks", "port", s.socksPort)
	set("org.gnome.system.proxy.http", "host", s.httpHost)
	set("org.gnome.system.proxy.http", "port", s.httpPort)
	if s.hasHTTPEnabled {
		set("org.gnome.system.proxy.http", "enabled", s.httpEnabled)
	}
	set("org.gnome.system.proxy.https", "host", s.httpsHost)
	set("org.gnome.system.proxy.https", "port", s.httpsPort)
	set("org.gnome.system.proxy", "use-same-proxy", s.useSameProxy)
	set("org.gnome.system.proxy", "ignore-hosts", s.ignoreHosts)
	mode := s.mode
	if mode == "" {
		mode = "'none'"
	}
	set("org.gnome.system.proxy", "mode", mode)
	return firstErr
}

func (m *unixManager) snapshotKDE() kdeSnapshot {
	if m.kReadCmd == "" {
		return kdeSnapshot{proxyType: "0"}
	}
	read := func(key string) string {
		out, err := m.runner.Run(m.kReadCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}
	s := kdeSnapshot{
		proxyType:  read("ProxyType"),
		authMode:   read("AuthMode"),
		socksProxy: read("socksProxy"),
		httpProxy:  read("httpProxy"),
		httpsProxy: read("httpsProxy"),
		noProxyFor: read("NoProxyFor"),
	}
	if s.proxyType == "" {
		s.proxyType = "0"
	}
	return s
}

func (m *unixManager) applyKDE() error {
	write := func(key, val string) error {
		_, err := m.runner.Run(m.kWriteCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, val)
		return err
	}
	setSOCKS := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeSOCKS5
	setHTTP := m.cfg.Mode == ModeAuto || m.cfg.Mode == ModeHTTP

	if setSOCKS {
		if err := write("socksProxy", "socks://"+m.hostPort); err != nil {
			return err
		}
	} else {
		_ = write("socksProxy", "")
	}
	if setHTTP {
		if err := write("httpProxy", "http://"+m.hostPort); err != nil {
			return err
		}
		if err := write("httpsProxy", "http://"+m.hostPort); err != nil {
			return err
		}
	} else {
		_ = write("httpProxy", "")
		_ = write("httpsProxy", "")
	}
	if err := write("NoProxyFor", strings.Join(m.cfg.Bypass, ",")); err != nil {
		return err
	}
	if err := write("AuthMode", "0"); err != nil {
		return err
	}
	if err := write("ProxyType", "1"); err != nil {
		return err
	}
	m.notifyKDE()
	return nil
}

func (m *unixManager) restoreKDE(s *kdeSnapshot) error {
	var firstErr error
	write := func(key, val string) {
		if _, err := m.runner.Run(m.kWriteCmd, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, val); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	write("socksProxy", s.socksProxy)
	write("httpProxy", s.httpProxy)
	write("httpsProxy", s.httpsProxy)
	write("NoProxyFor", s.noProxyFor)
	if s.authMode != "" {
		write("AuthMode", s.authMode)
	}
	pt := s.proxyType
	if pt == "" {
		pt = "0"
	}
	write("ProxyType", pt)
	m.notifyKDE()
	return firstErr
}

func (m *unixManager) notifyKDE() {
	if _, err := m.runner.LookPath("dbus-send"); err == nil {
		_, _ = m.runner.Run("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")
		return
	}
	for _, cmd := range []string{"qdbus6", "qdbus"} {
		if _, err := m.runner.LookPath(cmd); err == nil {
			_, _ = m.runner.Run(cmd, "org.kde.kded6", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "")
			return
		}
	}
}

func formatGVariantString(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "'" + escaped + "'"
}

func formatGVariantStringArray(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, formatGVariantString(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func hasLine(out, target string) bool {
	for _, raw := range strings.Split(out, "\n") {
		if strings.TrimSpace(raw) == target {
			return true
		}
	}
	return false
}
