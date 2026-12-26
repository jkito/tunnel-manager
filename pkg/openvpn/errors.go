package openvpn

import (
	"errors"
	"strings"
)

var (
	ErrAlreadyRunning     = errors.New("openvpn: client is already running")
	ErrTimeout            = errors.New("openvpn: connection timed out or context cancelled")
	ErrBinaryNotFound     = errors.New("openvpn: binary not found in PATH")
	ErrConnectionFailed   = errors.New("openvpn: process exited with error")
	ErrInvalidCredentials = errors.New("openvpn: authentication failed")
	ErrDisconnectFailed   = errors.New("openvpn: could not confirm disconnect")
	ErrConfigMissing      = errors.New("openvpn: config not set")
	ErrManagementAuth     = errors.New("openvpn: management interface authentication failed")
)

var knownErrorMatchers = map[string]error{
	"AUTH_FAILED":                  ErrInvalidCredentials,
	"auth-failure":                 ErrInvalidCredentials,
	"Connection refused":           ErrConnectionFailed,
	"Permission denied":            ErrConnectionFailed,
	"TLS Error":                    ErrConnectionFailed,
	"error parsing ca certificate": ErrConnectionFailed,
	"Cannot load certificate file": ErrConnectionFailed,
}

func detectLogError(line string) error {
	for key, err := range knownErrorMatchers {
		if strings.Contains(line, key) {
			return err
		}
	}
	return nil
}
