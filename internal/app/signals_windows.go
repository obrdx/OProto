// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package app

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	ctrlCEvent        = 0
	ctrlBreakEvent    = 1
	ctrlCloseEvent    = 2
	ctrlLogoffEvent   = 5
	ctrlShutdownEvent = 6
)

var (
	modKernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procSetConsoleCtrlHandler = modKernel32.NewProc("SetConsoleCtrlHandler")
)

// NotifyShutdown listens for standard interrupt/SIGTERM signals AND registers a
// Windows Console Control Handler so clicking the terminal window close button
// (CTRL_CLOSE_EVENT) or logging off triggers graceful context cancellation and
// waits briefly for the caller's deferred cleanup (such as restoring WinINET
// system proxy settings) before returning to Windows.
func NotifyShutdown(parent context.Context, _ bool) (context.Context, func()) {
	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	cleanupDone := make(chan struct{})
	var closeOnce sync.Once

	cb := syscall.NewCallback(func(ctrlType uintptr) uintptr {
		switch ctrlType {
		case ctrlCEvent, ctrlBreakEvent, ctrlCloseEvent, ctrlLogoffEvent, ctrlShutdownEvent:
			cancel()
			// Wait up to 3 seconds for deferred cleanup (e.g. sysproxy restore)
			// before allowing Windows to terminate the console process.
			select {
			case <-cleanupDone:
			case <-time.After(3 * time.Second):
			}
			return 1
		default:
			return 0
		}
	})
	registered := false
	if r, _, _ := procSetConsoleCtrlHandler.Call(cb, 1); r != 0 {
		registered = true
	}

	finish := func() {
		cancel()
		closeOnce.Do(func() {
			close(cleanupDone)
			if registered {
				_, _, _ = procSetConsoleCtrlHandler.Call(cb, 0)
			}
		})
	}
	return ctx, finish
}
