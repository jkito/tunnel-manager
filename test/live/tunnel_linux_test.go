//go:build linux

package live

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	tunnelManager string
	bitmaskRoot   string
	certPath      string
	connectBinEnv []string
	cliEnv        []string
)

// livePKExec runs the CLIs unprivileged through setpriv, so the tunnel
// goes through pkexec exactly like on a users machine; set by the
// container test setup.
var livePKExec = os.Getenv("TUNNEL_MANAGER_LIVE_PKEXEC") == "1"

var _ = Describe("TunnelManager against the live gateway", Ordered, func() {
	BeforeAll(func() {
		tunnelManager, bitmaskRoot = liveBinPaths()
		mustBin(bitmaskRoot, tunnelManager)
		connectBinEnv = append(os.Environ(), "TUNNEL_MANAGER_BITMASK_ROOT="+bitmaskRoot)
		cliEnv = os.Environ()
		if !livePKExec {
			cliEnv = connectBinEnv
		}

		certPath = filepath.Join(GinkgoT().TempDir(), "cert.pem")
		Expect(os.WriteFile(certPath, fetchCertBlob(), 0o600)).To(Succeed())
		if livePKExec {
			// the unprivileged CLI has to read the cert
			Expect(os.Chmod(filepath.Dir(certPath), 0o755)).To(Succeed())
			Expect(os.Chmod(certPath, 0o644)).To(Succeed())
		}
	})

	It("connects, isolates the traffic and disconnects", func() {
		// the host egress IP before the tunnel goes up
		hostIP := curl(echoURL)
		Expect(hostIP).NotTo(BeEmpty(), "need direct internet access to run the live spec")

		tmp, err := os.MkdirTemp("", "tunnel-live-run-*")
		Expect(err).NotTo(HaveOccurred())
		logPath := filepath.Join(tmp, "connect.log")
		logFile, err := os.Create(logPath)
		Expect(err).NotTo(HaveOccurred())

		connect := runCLI("connect",
			"--gateway-ip", liveGatewayIP,
			"--gateway-port", "8081",
			"--protocol", liveProtocol,
			"--cert", certPath)
		connect.Env = cliEnv
		connect.Stdout = logFile
		connect.Stderr = logFile
		Expect(connect.Start()).To(Succeed())
		DeferCleanup(func() {
			// hard teardown: whatever failed, restore the host
			_ = connect.Process.Signal(os.Interrupt)
			done := make(chan error, 1)
			go func() { done <- connect.Wait() }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = connect.Process.Kill()
			}
			_ = exec.Command(bitmaskRoot, "openvpn", "stop").Run()
			_ = exec.Command(bitmaskRoot, "firewall", "stop").Run()
			_ = logFile.Close()
		})

		// the tunnel comes up
		Eventually(func() string {
			data, _ := os.ReadFile(logPath)
			return string(data)
		}, "90s", "1s").Should(ContainSubstring("status: connected"))

		// the tunnel interface is up; routing itself is whatever the
		// gateway pushes - the firewall is the enforcement layer
		Eventually(func() string {
			return output("ip", "-o", "link", "show")
		}, "10s", "500ms").Should(ContainSubstring("tun"))

		// the firewall allows the gateway and the VPN DNS only
		filter := output("iptables", "-S")
		Expect(filter).To(ContainSubstring("bitmask"))
		Expect(filter).To(ContainSubstring(liveGatewayIP))
		Expect(output("iptables", "-t", "nat", "-S")).To(ContainSubstring("10.42.0.1:53"))
		Expect(output("ip6tables", "-S")).To(ContainSubstring("bitmask"))

		// traffic egresses through the VPN, not the host link
		Eventually(func() string {
			return curl(echoURL)
		}, "30s", "2s").ShouldNot(Equal(hostIP))

		// direct traffic outside the tunnel is dropped
		physDev := routeDevice(liveGatewayIP)
		direct := exec.Command("curl", "-s", "--max-time", "5", "--interface", physDev, blockedURL)
		Expect(direct.Run()).NotTo(Succeed(), "traffic outside the tunnel should be dropped")

		// the one-shot commands agree
		status := runCLI("status")
		status.Env = cliEnv
		out, err := status.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "%s", out)
		Expect(strings.TrimSpace(string(out))).To(Equal("connected"))

		disconnect := runCLI("disconnect")
		disconnect.Env = cliEnv
		out, err = disconnect.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "%s", out)

		waitDone := make(chan error, 1)
		go func() { waitDone <- connect.Wait() }()
		Eventually(waitDone).Should(Receive(BeNil()))

		// the host is back to normal
		Expect(output("iptables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(output("ip6tables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(output("ip", "-o", "link", "show")).NotTo(ContainSubstring("tun"))
		Eventually(func() string {
			return curl(echoURL)
		}, "30s", "2s").Should(Equal(hostIP))
	})
})

// runCLI builds a tunnel-manager invocation; in the pkexec mode it runs
// as an unprivileged user, like a real desktop session.
func runCLI(args ...string) *exec.Cmd {
	if livePKExec {
		return exec.Command("setpriv", append([]string{
			"--reuid", "nobody", "--regid", "nogroup", "--clear-groups", tunnelManager,
		}, args...)...)
	}
	return exec.Command(tunnelManager, args...)
}

// routeDevice returns the interface the route to the gateway uses.
func routeDevice(ip string) string {
	out := output("ip", "route", "get", ip)
	match := regexp.MustCompile(`dev (\S+)`).FindStringSubmatch(out)
	ExpectWithOffset(1, match).To(HaveLen(2), "no device in %q", out)
	return match[1]
}
