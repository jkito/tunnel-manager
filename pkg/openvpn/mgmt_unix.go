//go:build linux || darwin

package openvpn

import (
	"net"
	"path/filepath"
)

// listenManagement opens the unix socket openvpn connects back to and
// returns the --management arguments pointing at it. The socket lives
// in the per-run temp dir, so file permissions guard it.
func listenManagement(pwFile string) (net.Listener, []string, error) {
	path := filepath.Join(filepath.Dir(pwFile), "mgmt.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	return listener, []string{"--management", path, "unix", pwFile, "--management-client"}, nil
}
