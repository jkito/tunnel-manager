//go:build windows

package main

import "errors"

// stopping is handled by the tunnel-manager client through the
// interactive service, not by the one-shot CLI
func stopProcess(int) error {
	return errors.New("bitmask-root: openvpn stop is not supported on windows")
}
