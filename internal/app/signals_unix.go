// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package app

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// NotifyShutdown returns a context canceled on OS termination signals plus a
// finish callback that releases signal handlers. On Unix, client mode also
// treats SIGHUP (terminal hangup) as graceful shutdown so system proxy settings
// are always restored.
func NotifyShutdown(parent context.Context, catchHUP bool) (context.Context, func()) {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if catchHUP {
		sigs = append(sigs, syscall.SIGHUP)
	}
	ctx, cancel := signal.NotifyContext(parent, sigs...)
	return ctx, cancel
}
