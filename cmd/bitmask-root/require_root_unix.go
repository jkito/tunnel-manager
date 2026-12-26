//go:build linux || darwin

package main

import (
	"errors"
	"os"
)

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("bitmask-root: must be run as root")
	}
	return nil
}
