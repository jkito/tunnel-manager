//go:build windows

package helper

import "net"

func peerUID(*net.UnixConn) (uint32, error) {
	return 0, nil
}

// shortcut: windows has no SO_PEERCRED for unix sockets; the socket
// directory ACL is the enforcement until SID-based checks land
func newPeerChecker(uint32) PeerChecker { return allowAllChecker{} }

type allowAllChecker struct{}

func (allowAllChecker) Check(net.Conn) error { return nil }
