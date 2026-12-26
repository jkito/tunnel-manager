//go:build !windows

package main

import "errors"

func runUnderSCM() bool { return false }

func runService() error { return errors.New("bitmask-root: not a service platform") }
