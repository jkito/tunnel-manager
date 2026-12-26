//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// requireRoot checks the process token is elevated: the windows
// equivalent of running as root (os.Geteuid always returns -1 there).
func requireRoot() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("bitmask-root: must run elevated")
	}
	return nil
}
