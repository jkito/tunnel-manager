package openvpn

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
)

// DefaultPidfile is where the pid of a running openvpn is published so
// other processes can stop it.
const DefaultPidfile = "/var/run/bitmask-openvpn.pid"

// PidfilePath resolves the pidfile path, allowing tests and custom
// deployments to relocate it.
func PidfilePath() string {
	if p := os.Getenv("TUNNEL_MANAGER_PIDFILE"); p != "" {
		return p
	}
	return DefaultPidfile
}

// Gateway is the remote endpoint an openvpn client connects to.
type Gateway struct {
	IP       netip.Addr
	Port     int
	Protocol string // "udp" or "tcp"
}

// BuildConfig renders the openvpn config file for a gateway with the
// platform's default directives. The cert blob is the menshen
// /openvpn/cert response: its <key>, <cert> and <ca> sections are
// openvpn inline directives and are embedded as-is.
func BuildConfig(gw Gateway, cert []byte) ([]byte, error) {
	if !gw.IP.IsValid() || !gw.IP.Is4() {
		return nil, fmt.Errorf("openvpn: invalid gateway ip %q", gw.IP.String())
	}
	if gw.Port <= 0 || gw.Port > 65535 {
		return nil, fmt.Errorf("openvpn: invalid gateway port %d", gw.Port)
	}
	protocol := strings.ToLower(gw.Protocol)
	if protocol != "udp" && protocol != "tcp" {
		return nil, fmt.Errorf("openvpn: unsupported protocol %q", gw.Protocol)
	}
	blob := string(cert)
	if !strings.Contains(blob, "BEGIN CERTIFICATE") || !strings.Contains(blob, "BEGIN PRIVATE KEY") {
		return nil, fmt.Errorf("openvpn: cert blob is missing key or certificate material")
	}

	var b strings.Builder
	fmt.Fprintln(&b, "client")
	fmt.Fprintln(&b, "dev tun")
	fmt.Fprintln(&b, "nobind")
	fmt.Fprintln(&b, "tls-client")
	fmt.Fprintln(&b, "remote-cert-tls server")
	fmt.Fprintln(&b, "tls-version-min 1.2")
	fmt.Fprintln(&b, "script-security 1")
	fmt.Fprintln(&b, "setenv LEAPOPENVPN 1")
	fmt.Fprintln(&b, "verb 3")
	fmt.Fprintln(&b, "persist-tun")
	if runtime.GOOS != "windows" {
		// the windows openvpn build rejects --user
		fmt.Fprintln(&b, "user nobody")
	}
	fmt.Fprintln(&b, "connect-timeout 10")
	fmt.Fprintln(&b, "pull-filter ignore ifconfig-ipv6")
	fmt.Fprintln(&b, "pull-filter ignore route-ipv6")
	fmt.Fprintf(&b, "remote %s %d %s\n\n", gw.IP, gw.Port, protocol)
	b.WriteString(strings.TrimSpace(blob))
	b.WriteString("\n")
	return []byte(b.String()), nil
}
