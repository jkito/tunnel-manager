package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The full wiring without a reachable gateway: the connect CLI raises
// the firewall, starts openvpn through the config builder and reports
// the management state, then SIGINT tears the whole stack down.
var _ = Describe("TunnelManager wiring", Ordered, func() {
	BeforeAll(func() {
		if os.Getenv("TUNNEL_MANAGER_E2E_CHILD") != "1" || os.Geteuid() != 0 {
			Skip("runs inside the network namespace harness")
		}
		Expect(exec.Command("ip", "link", "set", "lo", "up").Run()).To(Succeed())
		Expect(exec.Command("ip", "route", "replace", "default", "dev", "lo").Run()).To(Succeed())
	})

	It("runs the connect lifecycle through the tunnel-manager CLI", func() {
		tmp := GinkgoT().TempDir()
		certPath := filepath.Join(tmp, "cert.pem")
		blob, err := os.ReadFile(filepath.Join("testdata", "e2e-cert.pem"))
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(certPath, blob, 0o600)).To(Succeed())

		logPath := filepath.Join(tmp, "connect.log")
		logFile, err := os.Create(logPath)
		Expect(err).NotTo(HaveOccurred())
		pidfile := filepath.Join(tmp, "openvpn.pid")

		env := append(os.Environ(),
			"TUNNEL_MANAGER_BITMASK_ROOT="+binPath("bitmask-root"),
			"TUNNEL_MANAGER_PIDFILE="+pidfile,
		)
		connect := exec.Command(binPath("tunnel-manager"), "connect",
			"--gateway-ip", "185.246.190.66",
			"--gateway-port", "8081",
			"--protocol", "udp",
			"--cert", certPath)
		connect.Env = env
		connect.Stdout = logFile
		connect.Stderr = logFile
		Expect(connect.Start()).To(Succeed())
		DeferCleanup(func() {
			_ = connect.Process.Signal(os.Interrupt)
			done := make(chan error, 1)
			go func() { done <- connect.Wait() }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = connect.Process.Kill()
			}
			_ = logFile.Close()
		})

		// the CLI reports the tunnel state while connecting
		Eventually(func() string {
			data, _ := os.ReadFile(logPath)
			return string(data)
		}, "30s", "500ms").Should(ContainSubstring("status: connecting"))

		// the firewall is up for the configured gateway only
		Eventually(func() string {
			return output("iptables", "-S")
		}, "10s", "200ms").Should(SatisfyAll(
			ContainSubstring("bitmask"),
			ContainSubstring("185.246.190.66"),
		))
		Expect(output("iptables", "-t", "nat", "-S")).To(ContainSubstring("10.42.0.1:53"))

		// openvpn retries against the unreachable gateway
		Eventually(func() string {
			data, _ := os.ReadFile(logPath)
			return string(data)
		}, "30s", "500ms").Should(ContainSubstring("RECONNECTING"))

		// SIGINT tears the whole stack down
		Expect(connect.Process.Signal(os.Interrupt)).To(Succeed())
		waitDone := make(chan error, 1)
		go func() { waitDone <- connect.Wait() }()
		Eventually(waitDone, "30s").Should(Receive(BeNil()))

		Expect(output("iptables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(output("ip6tables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(pidfile).NotTo(BeAnExistingFile())
	})

	It("rejects invalid invocations", func() {
		out, err := exec.Command(binPath("tunnel-manager"), "connect",
			"--gateway-ip", "notanip",
			"--gateway-port", "8081",
			"--protocol", "udp",
			"--cert", "whatever").CombinedOutput()
		Expect(err).To(HaveOccurred())
		Expect(string(out)).To(ContainSubstring("invalid gateway-ip"))
	})
})
