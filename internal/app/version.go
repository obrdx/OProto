// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"fmt"
	"runtime"
)

// Build metadata (overrideable via -ldflags "-X github.com/obrdx/OProto/internal/app.Version=...").
var (
	Version         = "dev"
	Commit          = "none"
	BuildDate       = "unknown"
	ProtocolVersion = "v1"
)

// VersionString formats a single-line version banner.
func VersionString() string {
	return fmt.Sprintf("OProto %s (protocol=%s commit=%s built=%s %s %s/%s)",
		Version, ProtocolVersion, Commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// RunVersion prints build and protocol version information.
func RunVersion(_ []string) error {
	fmt.Println(VersionString())
	return nil
}
