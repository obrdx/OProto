// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin

package sysproxy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

type fakeDarwinRunner struct {
	calls     [][]string
	responses map[string]string
	failOn    string
}

func (f *fakeDarwinRunner) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.failOn != "" && strings.Contains(line, f.failOn) {
		return "", errors.New("simulated command failure")
	}
	if resp, ok := f.responses[line]; ok {
		return resp, nil
	}
	return "", nil
}

func TestDarwinDiscoverSnapshotApplyAndRestore(t *testing.T) {
	runner := &fakeDarwinRunner{
		responses: map[string]string{
			"networksetup -listnetworkserviceorder": `An asterisk (*) denotes that a network service is disabled.
(1) Ethernet LAN
(Hardware Port: Ethernet LAN, Device: en5)

(*) Disabled USB
(Hardware Port: Disabled USB, Device: en9)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(3) Surge
(Hardware Port: com.nssurge.surge-mac, Device: )
`,
			"route -n get default": `   route to: default
destination: default
    gateway: 192.168.1.1
  interface: en5
`,
			"networksetup -getsocksfirewallproxy Ethernet LAN": "Enabled: Yes\nServer: 127.0.0.1\nPort: 6153\n",
			"networksetup -getwebproxy Ethernet LAN":           "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getsecurewebproxy Ethernet LAN":     "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getproxybypassdomains Ethernet LAN": "localhost\n*.local\n",
			"networksetup -getsocksfirewallproxy Wi-Fi":        "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getwebproxy Wi-Fi":                  "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getsecurewebproxy Wi-Fi":            "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getproxybypassdomains Wi-Fi":        "There aren't any Bypass Domains set on Wi-Fi.\n",
		},
	}

	m := &darwinManager{
		runner: runner,
		activeDevs: func() map[string]bool {
			return map[string]bool{"en5": true, "en0": true}
		},
		host:     "127.0.0.1",
		port:     1080,
		hostPort: "127.0.0.1:1080",
		cfg: Config{
			Address: "127.0.0.1:1080",
			Mode:    ModeAuto,
			Bypass:  []string{"localhost", "127.0.0.1"},
		},
	}

	st, err := m.Enable()
	if err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if !st.Enabled || !reflect.DeepEqual(st.Services, []string{"Ethernet LAN", "Wi-Fi"}) {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Verify SOCKS5 + HTTP/HTTPS were applied to both active services (and disabled/VPN services were skipped).
	joined := flattenCalls(runner.calls)
	for _, want := range []string{
		"networksetup -setsocksfirewallproxy Ethernet LAN 127.0.0.1 1080",
		"networksetup -setsocksfirewallproxystate Ethernet LAN on",
		"networksetup -setwebproxy Ethernet LAN 127.0.0.1 1080",
		"networksetup -setsecurewebproxy Ethernet LAN 127.0.0.1 1080",
		"networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 1080",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected call %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "Disabled USB") || strings.Contains(joined, "Surge") {
		t.Errorf("should not touch disabled or virtual empty-device services:\n%s", joined)
	}

	runner.calls = nil
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	restored := flattenCalls(runner.calls)
	// Ethernet LAN had SOCKS5 previously enabled on 127.0.0.1:6153 -> must restore it!
	for _, want := range []string{
		"networksetup -setsocksfirewallproxy Ethernet LAN 127.0.0.1 6153",
		"networksetup -setsocksfirewallproxystate Ethernet LAN on",
		"networksetup -setwebproxystate Ethernet LAN off",
		"networksetup -setproxybypassdomains Ethernet LAN localhost *.local",
		"networksetup -setsocksfirewallproxystate Wi-Fi off",
		"networksetup -setproxybypassdomains Wi-Fi Empty",
	} {
		if !strings.Contains(restored, want) {
			t.Errorf("expected restore call %q in:\n%s", want, restored)
		}
	}
}

func TestDarwinSOCKS5OnlyAndRollbackOnFailure(t *testing.T) {
	runner := &fakeDarwinRunner{
		responses: map[string]string{
			"networksetup -listnetworkserviceorder": "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n",
			"route -n get default":                  "interface: en0\n",
			"networksetup -getsocksfirewallproxy Wi-Fi": "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getwebproxy Wi-Fi":           "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getsecurewebproxy Wi-Fi":     "Enabled: No\nServer: \nPort: 0\n",
			"networksetup -getproxybypassdomains Wi-Fi": "There aren't any Bypass Domains set on Wi-Fi.\n",
		},
		failOn: "-setproxybypassdomains Wi-Fi localhost",
	}
	m := &darwinManager{
		runner:     runner,
		activeDevs: func() map[string]bool { return map[string]bool{"en0": true} },
		host:       "127.0.0.1",
		port:       1080,
		hostPort:   "127.0.0.1:1080",
		cfg: Config{
			Address: "127.0.0.1:1080",
			Mode:    ModeSOCKS5,
			Bypass:  []string{"localhost"},
		},
	}
	if _, err := m.Enable(); err == nil {
		t.Fatal("expected Enable to fail on simulated error")
	}
	calls := flattenCalls(runner.calls)
	if strings.Contains(calls, "-setwebproxy") {
		t.Errorf("ModeSOCKS5 should not touch HTTP web proxy:\n%s", calls)
	}
	if !strings.Contains(calls, "networksetup -setsocksfirewallproxystate Wi-Fi off") {
		t.Errorf("expected rollback to disable SOCKS proxy:\n%s", calls)
	}
}

func flattenCalls(calls [][]string) string {
	lines := make([]string, 0, len(calls))
	for _, c := range calls {
		lines = append(lines, strings.Join(c, " "))
	}
	return strings.Join(lines, "\n")
}
