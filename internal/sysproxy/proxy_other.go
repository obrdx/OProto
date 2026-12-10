// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !darwin && !windows && !linux && !freebsd && !openbsd && !netbsd && !dragonfly

package sysproxy

import "runtime"

func newPlatformManager(_ string, _ int, _ string, _ Config) (Manager, error) {
	return nil, ErrUnsupported
}

func clearPlatformProxy() error {
	return ErrUnsupported
}

func queryPlatformStatus() (Status, error) {
	return Status{Platform: runtime.GOOS, Backend: "unsupported"}, ErrUnsupported
}
