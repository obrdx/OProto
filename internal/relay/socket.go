// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"net"
	"time"
)

// DefaultSocketBuffer is the target kernel TCP/UDP socket buffer size (4 MiB)
// used for high-BDP links. Kernel caps are respected silently.
const DefaultSocketBuffer = 4 << 20

// TuneTCPConn enables TCP_NODELAY, OS keepalive, and enlarged kernel buffers.
func TuneTCPConn(conn net.Conn, bufSize int) {
	tc, ok := conn.(*net.TCPConn)
	if !ok || tc == nil {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	if bufSize > 0 {
		_ = tc.SetReadBuffer(bufSize)
		_ = tc.SetWriteBuffer(bufSize)
	}
}

// TuneUDPConn enlarges kernel send/receive buffers on UDP sockets to absorb
// high-PPS bursts without kernel queue drops.
func TuneUDPConn(conn net.PacketConn, bufSize int) {
	uc, ok := conn.(*net.UDPConn)
	if !ok || uc == nil {
		return
	}
	if bufSize > 0 {
		_ = uc.SetReadBuffer(bufSize)
		_ = uc.SetWriteBuffer(bufSize)
	}
}

// NewDialer constructs a TCP/UDP dialer tuned with OS keepalives.
func NewDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
}
