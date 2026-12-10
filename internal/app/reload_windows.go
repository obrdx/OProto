// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package app

import (
	"context"

	"github.com/obrdx/OProto/pkg/oproto"
)

func startReloadWatcher(_ context.Context, _ string, _ *oproto.TCPPeerStore) {
	// Windows does not deliver POSIX SIGHUP signals.
}
