// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package sysproxy

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsRegPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	modWininet             = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionRefresh              = 37
	internetOptionSettingsChanged      = 39
	internetOptionPerConnectionOption  = 75
	internetOptionProxySettingsChanged = 95

	internetPerConnFlags         = 1
	internetPerConnProxyServer   = 2
	internetPerConnProxyBypass   = 3
	internetPerConnAutoConfigURL = 4

	proxyTypeDirect       = 1
	proxyTypeProxy        = 2
	proxyTypeAutoProxyURL = 4
	proxyTypeAutoDetect   = 8
)

type internetPerConnOptionList struct {
	dwSize        uint32
	pszConnection uintptr
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      uintptr
}

type internetPerConnOption struct {
	dwOption uint32
	value    uint64
}

type windowsSnapshot struct {
	proxyEnable   uint32
	proxyServer   string
	hasServer     bool
	proxyOverride string
	hasOverride   bool
	autoConfigURL string
	hasAutoConfig bool
}

type windowsManager struct {
	host     string
	port     int
	hostPort string
	cfg      Config
	mu       sync.Mutex
	enabled  bool
	snapshot *windowsSnapshot
}

func newPlatformManager(host string, port int, hostPort string, cfg Config) (Manager, error) {
	return &windowsManager{
		host:     host,
		port:     port,
		hostPort: hostPort,
		cfg:      cfg,
	}, nil
}

func clearPlatformProxy() error {
	return applyWinINETOptions(proxyTypeDirect|proxyTypeAutoDetect, "", "", "")
}

func queryPlatformStatus() (Status, error) {
	snap, err := readWindowsSnapshot()
	if err != nil {
		return Status{Platform: "windows", Backend: "wininet"}, err
	}
	enabled := snap.proxyEnable != 0 && snap.proxyServer != ""
	summary := "disabled"
	if enabled {
		summary = snap.proxyServer
	} else if snap.autoConfigURL != "" {
		summary = "PAC: " + snap.autoConfigURL
	}
	return Status{
		Platform: "windows",
		Backend:  "wininet",
		Enabled:  enabled,
		Address:  snap.proxyServer,
		Summary:  summary,
	}, nil
}

func (m *windowsManager) Enable() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.enabled {
		return m.statusLocked(), nil
	}

	snap, err := readWindowsSnapshot()
	if err != nil {
		return Status{}, fmt.Errorf("read Windows proxy settings: %w", err)
	}

	proxyServer := FormatWindowsProxyServer(m.hostPort, m.cfg.Mode)
	proxyBypass := FormatWindowsBypass(m.cfg.Bypass)
	if err := applyWinINETOptions(proxyTypeProxy|proxyTypeDirect, proxyServer, proxyBypass, ""); err != nil {
		return Status{}, fmt.Errorf("apply Windows system proxy: %w", err)
	}

	m.snapshot = &snap
	m.enabled = true
	return m.statusLocked(), nil
}

func (m *windowsManager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled && m.snapshot == nil {
		return nil
	}
	snap := m.snapshot
	m.snapshot = nil
	m.enabled = false

	if snap == nil {
		return clearPlatformProxy()
	}

	flags := uint32(proxyTypeDirect)
	if snap.proxyEnable != 0 && snap.proxyServer != "" {
		flags |= proxyTypeProxy
	}
	if snap.hasAutoConfig && snap.autoConfigURL != "" {
		flags |= proxyTypeAutoProxyURL
	}
	if flags == proxyTypeDirect {
		flags |= proxyTypeAutoDetect
	}

	if err := applyWinINETOptions(flags, snap.proxyServer, snap.proxyOverride, snap.autoConfigURL); err != nil {
		return err
	}
	// Cleanly remove values that did not exist before Enable if proxy was off.
	if k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.SET_VALUE); err == nil {
		defer k.Close()
		if !snap.hasServer {
			_ = k.DeleteValue("ProxyServer")
		}
		if !snap.hasOverride {
			_ = k.DeleteValue("ProxyOverride")
		}
		if !snap.hasAutoConfig {
			_ = k.DeleteValue("AutoConfigURL")
		}
	}
	return nil
}

func (m *windowsManager) Status() (Status, error) {
	m.mu.Lock()
	if m.enabled {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, nil
	}
	m.mu.Unlock()
	return queryPlatformStatus()
}

func (m *windowsManager) statusLocked() Status {
	proxyServer := FormatWindowsProxyServer(m.hostPort, m.cfg.Mode)
	return Status{
		Platform: "windows",
		Backend:  "wininet",
		Enabled:  m.enabled,
		Mode:     m.cfg.Mode,
		Address:  m.hostPort,
		Summary:  fmt.Sprintf("WinINET ProxyServer=%s", proxyServer),
	}
}

func readWindowsSnapshot() (windowsSnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE)
	if err != nil {
		return windowsSnapshot{}, err
	}
	defer k.Close()

	var snap windowsSnapshot
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		snap.proxyEnable = uint32(v)
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		snap.proxyServer = strings.TrimSpace(v)
		snap.hasServer = true
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		snap.proxyOverride = strings.TrimSpace(v)
		snap.hasOverride = true
	}
	if v, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		snap.autoConfigURL = strings.TrimSpace(v)
		snap.hasAutoConfig = true
	}
	return snap, nil
}

func internetSetOption(option uintptr, lpBuffer uintptr, dwBufferSize uintptr) error {
	r0, _, err := syscall.SyscallN(procInternetSetOptionW.Addr(), 0, option, lpBuffer, dwBufferSize)
	if r0 != 1 {
		return err
	}
	return nil
}

func applyWinINETOptions(flags uint32, proxyServer, proxyBypass, autoConfigURL string) error {
	var (
		opts      []internetPerConnOption
		keepAlive []*uint16
	)

	var flagsOpt internetPerConnOption
	flagsOpt.dwOption = internetPerConnFlags
	*(*uint32)(unsafe.Pointer(&flagsOpt.value)) = flags
	opts = append(opts, flagsOpt)

	if flags&proxyTypeProxy != 0 || proxyServer != "" {
		ptr, err := windows.UTF16PtrFromString(proxyServer)
		if err != nil {
			return err
		}
		keepAlive = append(keepAlive, ptr)
		var opt internetPerConnOption
		opt.dwOption = internetPerConnProxyServer
		*(*uintptr)(unsafe.Pointer(&opt.value)) = uintptr(unsafe.Pointer(ptr))
		opts = append(opts, opt)
	}
	if proxyBypass != "" {
		ptr, err := windows.UTF16PtrFromString(proxyBypass)
		if err != nil {
			return err
		}
		keepAlive = append(keepAlive, ptr)
		var opt internetPerConnOption
		opt.dwOption = internetPerConnProxyBypass
		*(*uintptr)(unsafe.Pointer(&opt.value)) = uintptr(unsafe.Pointer(ptr))
		opts = append(opts, opt)
	}
	if flags&proxyTypeAutoProxyURL != 0 && autoConfigURL != "" {
		ptr, err := windows.UTF16PtrFromString(autoConfigURL)
		if err != nil {
			return err
		}
		keepAlive = append(keepAlive, ptr)
		var opt internetPerConnOption
		opt.dwOption = internetPerConnAutoConfigURL
		*(*uintptr)(unsafe.Pointer(&opt.value)) = uintptr(unsafe.Pointer(ptr))
		opts = append(opts, opt)
	}

	var list internetPerConnOptionList
	list.dwSize = uint32(unsafe.Sizeof(list))
	list.dwOptionCount = uint32(len(opts))
	list.pOptions = uintptr(unsafe.Pointer(&opts[0]))

	if err := internetSetOption(internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize)); err != nil {
		runtime.KeepAlive(keepAlive)
		runtime.KeepAlive(opts)
		return os.NewSyscallError("InternetSetOptionW(PER_CONNECTION_OPTION)", err)
	}
	runtime.KeepAlive(keepAlive)
	runtime.KeepAlive(opts)

	if err := internetSetOption(internetOptionSettingsChanged, 0, 0); err != nil {
		return os.NewSyscallError("InternetSetOptionW(SETTINGS_CHANGED)", err)
	}
	_ = internetSetOption(internetOptionProxySettingsChanged, 0, 0)
	if err := internetSetOption(internetOptionRefresh, 0, 0); err != nil {
		return os.NewSyscallError("InternetSetOptionW(REFRESH)", err)
	}
	return nil
}
