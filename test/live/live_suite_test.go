package live

import (
	"os"
	"runtime"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// TestLive verifies the full tunnel lifecycle against the real coopvpn
// beta gateway. Linux runs the CLI itself as root (or unprivileged via
// pkexec inside the test container); darwin and windows drive the
// privileged helper over its socket.
func TestLive(t *testing.T) {
	if os.Getenv("TUNNEL_MANAGER_LIVE") != "1" {
		t.Skip("live: set TUNNEL_MANAGER_LIVE=1 to run against the real gateway")
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Skipf("live: must run as root on linux (euid=%d)", os.Geteuid())
	}
	RegisterFailHandler(Fail)
	RunSpecs(t, "Tunnel Manager Live Suite")
}
