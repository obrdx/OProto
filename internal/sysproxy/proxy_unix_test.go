// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux || freebsd || openbsd || netbsd || dragonfly

package sysproxy

import (
	"errors"
	"strings"
	"testing"
)

type fakeUnixRunner struct {
	bins      map[string]bool
	responses map[string]string
	calls     []string
}

func (f *fakeUnixRunner) LookPath(file string) (string, error) {
	if f.bins[file] {
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("not found")
}

func (f *fakeUnixRunner) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if resp, ok := f.responses[line]; ok {
		return resp, nil
	}
	return "", nil
}

func TestUnixGnome42PlusAndKDE6SnapshotApplyRestore(t *testing.T) {
	runner := &fakeUnixRunner{
		bins: map[string]bool{
			"gsettings":     true,
			"kwriteconfig6": true,
			"kreadconfig6":  true,
			"dbus-send":     true,
		},
		responses: map[string]string{
			"gsettings list-schemas":                           "org.gnome.desktop.interface\norg.gnome.system.proxy\n",
			"gsettings get org.gnome.system.proxy mode":        "'none'\n",
			"gsettings list-keys org.gnome.system.proxy.http":  "host\nport\nuse-authentication\n",
			"gsettings get org.gnome.system.proxy use-same-proxy": "true\n",
			"gsettings get org.gnome.system.proxy ignore-hosts":   "['localhost', '127.0.0.0/8']\n",
			"gsettings get org.gnome.system.proxy.socks host":  "''\n",
			"gsettings get org.gnome.system.proxy.socks port":  "0\n",
			"gsettings get org.gnome.system.proxy.http host":   "''\n",
			"gsettings get org.gnome.system.proxy.http port":   "0\n",
			"gsettings get org.gnome.system.proxy.https host":  "''\n",
			"gsettings get org.gnome.system.proxy.https port":  "0\n",
			"kreadconfig6 --file kioslaverc --group Proxy Settings --key ProxyType": "0\n",
		},
	}

	m, err := newUnixManagerWithRunner(runner, "127.0.0.1", 1080, "127.0.0.1:1080", Config{
		Address: "127.0.0.1:1080",
		Mode:    ModeAuto,
		Bypass:  []string{"localhost", "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("newUnixManagerWithRunner failed: %v", err)
	}
	if !m.hasGSettings || m.hasHTTPEnabled || m.kWriteCmd != "kwriteconfig6" {
		t.Fatalf("unexpected detection: gsettings=%v httpEnabled=%v kde=%q", m.hasGSettings, m.hasHTTPEnabled, m.kWriteCmd)
	}

	st, err := m.Enable()
	if err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if !st.Enabled || st.Backend != "gsettings+kwriteconfig6" {
		t.Fatalf("unexpected status: %+v", st)
	}

	applied := strings.Join(runner.calls, "\n")
	for _, want := range []string{
		"gsettings set org.gnome.system.proxy.socks host '127.0.0.1'",
		"gsettings set org.gnome.system.proxy.socks port 1080",
		"gsettings set org.gnome.system.proxy.http host '127.0.0.1'",
		"gsettings set org.gnome.system.proxy mode 'manual'",
		"kwriteconfig6 --file kioslaverc --group Proxy Settings --key socksProxy socks://127.0.0.1:1080",
		"kwriteconfig6 --file kioslaverc --group Proxy Settings --key ProxyType 1",
	} {
		if !strings.Contains(applied, want) {
			t.Errorf("expected apply command %q in:\n%s", want, applied)
		}
	}
	// Modern GNOME 42+ does not have org.gnome.system.proxy.http enabled key -> must not set it.
	if strings.Contains(applied, "org.gnome.system.proxy.http enabled") {
		t.Errorf("should not set deprecated org.gnome.system.proxy.http enabled on GNOME 42+:\n%s", applied)
	}

	runner.calls = nil
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	restored := strings.Join(runner.calls, "\n")
	for _, want := range []string{
		"gsettings set org.gnome.system.proxy mode 'none'",
		"gsettings set org.gnome.system.proxy use-same-proxy true",
		"kwriteconfig6 --file kioslaverc --group Proxy Settings --key ProxyType 0",
	} {
		if !strings.Contains(restored, want) {
			t.Errorf("expected restore command %q in:\n%s", want, restored)
		}
	}
}

func TestUnixHeadlessReturnsUnsupported(t *testing.T) {
	runner := &fakeUnixRunner{bins: map[string]bool{}}
	_, err := newUnixManagerWithRunner(runner, "127.0.0.1", 1080, "127.0.0.1:1080", Config{Mode: ModeAuto})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}
}
