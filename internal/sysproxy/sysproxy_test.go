// SPDX-License-Identifier: GPL-3.0-or-later

package sysproxy

import (
	"strings"
	"testing"
)

func TestResolveLoopbackAddress(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
		wantHP   string
		wantErr  bool
	}{
		{"127.0.0.1:1080", "127.0.0.1", 1080, "127.0.0.1:1080", false},
		{"0.0.0.0:1080", "127.0.0.1", 1080, "127.0.0.1:1080", false},
		{":1080", "127.0.0.1", 1080, "127.0.0.1:1080", false},
		{"[::]:1080", "::1", 1080, "[::1]:1080", false},
		{"[::1]:10808", "::1", 10808, "[::1]:10808", false},
		{"localhost:7890", "localhost", 7890, "localhost:7890", false},
		{"127.0.0.1:0", "", 0, "", true},
		{"", "", 0, "", true},
		{"not-an-addr", "", 0, "", true},
	}
	for _, tc := range cases {
		h, p, hp, err := ResolveLoopbackAddress(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ResolveLoopbackAddress(%q): expected error, got %q:%d", tc.in, h, p)
			}
			continue
		}
		if err != nil {
			t.Errorf("ResolveLoopbackAddress(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if h != tc.wantHost || p != tc.wantPort || hp != tc.wantHP {
			t.Errorf("ResolveLoopbackAddress(%q) = (%q,%d,%q), want (%q,%d,%q)", tc.in, h, p, hp, tc.wantHost, tc.wantPort, tc.wantHP)
		}
	}
}

func TestParseModeAndWindowsFormatting(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Mode
	}{
		{"", ModeAuto},
		{"auto", ModeAuto},
		{"mixed", ModeAuto},
		{"socks5", ModeSOCKS5},
		{"socks", ModeSOCKS5},
		{"http", ModeHTTP},
	} {
		got, err := ParseMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseMode(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseMode("invalid"); err == nil {
		t.Fatal("expected error for invalid mode")
	}

	if got := FormatWindowsProxyServer("127.0.0.1:1080", ModeAuto); got != "http=127.0.0.1:1080;https=127.0.0.1:1080;socks=127.0.0.1:1080" {
		t.Fatalf("FormatWindowsProxyServer auto = %q", got)
	}
	if got := FormatWindowsProxyServer("127.0.0.1:1080", ModeSOCKS5); got != "socks=127.0.0.1:1080" {
		t.Fatalf("FormatWindowsProxyServer socks5 = %q", got)
	}
	if got := FormatWindowsProxyServer("[::1]:1080", ModeSOCKS5); got != "socks=[::1]:1080" {
		t.Fatalf("FormatWindowsProxyServer ipv6 socks5 = %q", got)
	}
	if got := FormatWindowsProxyServer("127.0.0.1:1080", ModeHTTP); got != "127.0.0.1:1080" {
		t.Fatalf("FormatWindowsProxyServer http = %q", got)
	}

	winBypass := FormatWindowsBypass(nil)
	for _, must := range []string{"localhost", "127.*", "10.*", "172.16.*", "172.31.*", "192.168.*", "[::1]", "<local>"} {
		if !strings.Contains(winBypass, must) {
			t.Errorf("FormatWindowsBypass missing %q in %q", must, winBypass)
		}
	}
}
