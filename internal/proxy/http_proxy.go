// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/obrdx/OProto/internal/relay"
)

func (s *MixedServer) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	if s.opts.Username != "" || s.opts.Password != "" {
		if !s.authenticateHTTPProxy(req) {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"OProto\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}

	_ = conn.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := ensurePort(req.Host, "443")
		dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		remote, action, err := s.dialTCPTarget(dialCtx, "http-connect", target)
		cancel()
		if err != nil {
			if action == RouteBlock {
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			} else {
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
			return
		}
		defer remote.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		up, down := relay.Stream(ctx, unwrapBuffered(conn, br), remote)
		s.upBytes.Add(up)
		s.downBytes.Add(down)
		return
	}

	// Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if host == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	target := ensurePort(host, "80")
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	remote, action, err := s.dialTCPTarget(dialCtx, "http-forward", target)
	cancel()
	if err != nil {
		if action == RouteBlock {
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		} else {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	defer remote.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	// Force Connection: close on non-upgrade plain HTTP requests so persistent
	// proxy connections cannot misroute subsequent requests for other hosts.
	if req.Header.Get("Upgrade") == "" {
		req.Close = true
		req.Header.Set("Connection", "close")
	}
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	if err := req.Write(remote); err != nil {
		return
	}
	up, down := relay.Stream(ctx, unwrapBuffered(conn, br), remote)
	s.upBytes.Add(up)
	s.downBytes.Add(down)
}

func (s *MixedServer) authenticateHTTPProxy(req *http.Request) bool {
	raw := req.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(raw, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	okUser := subtle.ConstantTimeCompare([]byte(user), []byte(s.opts.Username)) == 1
	okPass := subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.Password)) == 1
	return okUser && okPass
}

func ensurePort(hostPort, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
		return hostPort + ":" + defaultPort
	}
	return net.JoinHostPort(hostPort, defaultPort)
}
