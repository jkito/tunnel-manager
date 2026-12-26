//go:build windows

package openvpn

import (
	"net"
	"strconv"
)

// listenManagement opens a loopback TCP socket openvpn connects back
// to and returns the --management arguments pointing at it.
func listenManagement(pwFile string) (net.Listener, []string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	return listener, []string{"--management", "127.0.0.1", port, pwFile, "--management-client"}, nil
}
