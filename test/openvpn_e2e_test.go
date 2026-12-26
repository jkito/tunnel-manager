package test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"0xacab.org/leap/tunnel-manager/pkg/helper"
)

// openVPNConfig builds a TLS-mode client config pointing at an
// unreachable remote: openvpn starts, retries, and reports real state
// through the management interface without ever connecting. TLS mode
// keeps DCO enabled.
func openVPNConfig(retryMax int, credsPath string) string {
	return fmt.Sprintf(`client
dev tun
ca testdata/ca.crt
remote 127.0.0.1 1194
connect-timeout 2
connect-retry-max %d
auth-user-pass %s
verb 3
`, retryMax, credsPath)
}

var _ = Describe("OpenVPN", Ordered, func() {
	BeforeAll(func() {
		if os.Getenv("TUNNEL_MANAGER_E2E_CHILD") != "1" || os.Geteuid() != 0 {
			Skip("runs inside the network namespace harness")
		}
		Expect(exec.Command("ip", "link", "set", "lo", "up").Run()).To(Succeed())
		Expect(exec.Command("ip", "route", "replace", "default", "dev", "lo").Run()).To(Succeed())
	})

	It("runs the lifecycle through the one-shot CLI", func() {
		root := binPath("bitmask-root")
		tmp := GinkgoT().TempDir()
		pidfile := filepath.Join(tmp, "openvpn.pid")
		credsPath := filepath.Join(tmp, "creds")
		Expect(os.WriteFile(credsPath, []byte("user\npass\n"), 0o600)).To(Succeed())
		configPath := filepath.Join(tmp, "client.ovpn")
		Expect(os.WriteFile(configPath, []byte(openVPNConfig(9, credsPath)), 0o600)).To(Succeed())

		logPath := filepath.Join(tmp, "start.log")
		logFile, err := os.Create(logPath)
		Expect(err).NotTo(HaveOccurred())
		start := exec.Command(root, "openvpn", "start",
			"--config", configPath,
			"--pidfile", pidfile)
		start.Stdout = logFile
		start.Stderr = logFile
		Expect(start.Start()).To(Succeed())
		DeferCleanup(func() {
			if start.Process != nil {
				_ = start.Process.Kill()
			}
			_ = start.Wait()
		})

		// the pid is published and openvpn streams its retries
		Eventually(func() string {
			data, _ := os.ReadFile(pidfile)
			return string(data)
		}, "10s", "100ms").ShouldNot(BeEmpty())
		pid, err := strconv.Atoi(strings.TrimSpace(mustRead(pidfile)))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() string {
			return mustRead(logPath)
		}, "10s", "200ms").Should(ContainSubstring("Connection refused"))

		// a separate process stops openvpn, the start CLI exits cleanly
		out, err := exec.Command(root, "openvpn", "stop", "--pidfile", pidfile).CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "%s", out)
		Expect(start.Wait()).To(Succeed())
		Expect(pidfile).NotTo(BeAnExistingFile())
		dead, err := os.FindProcess(pid)
		Expect(err).NotTo(HaveOccurred())
		Expect(dead.Signal(syscall.Signal(0))).NotTo(Succeed())
	})

	It("fails to stop without a pidfile", func() {
		root := binPath("bitmask-root")
		missing := filepath.Join(GinkgoT().TempDir(), "missing.pid")
		out, err := exec.Command(root, "openvpn", "stop", "--pidfile", missing).CombinedOutput()
		Expect(err).To(HaveOccurred())
		Expect(string(out)).To(ContainSubstring("pidfile"))
	})

	It("manages the openvpn process over the helper socket", func() {
		tmp := GinkgoT().TempDir()
		socketPath := filepath.Join(tmp, "helper.sock")
		credsPath := filepath.Join(tmp, "creds")
		Expect(os.WriteFile(credsPath, []byte("user\npass\n"), 0o600)).To(Succeed())
		ctx, cancel := context.WithCancel(context.Background())
		var serveOut bytes.Buffer
		serve := exec.CommandContext(ctx, binPath("bitmask-root"), "serve", "--socket", socketPath)
		serve.Env = append(os.Environ(), "TUNNEL_MANAGER_PIDFILE="+filepath.Join(tmp, "openvpn.pid"))
		serve.Stdout = &serveOut
		serve.Stderr = &serveOut
		Expect(serve.Start()).To(Succeed())
		DeferCleanup(func() {
			cancel()
			_ = serve.Wait()
			if serveOut.Len() > 0 {
				GinkgoT().Logf("helper output:\n%s", serveOut.String())
			}
		})
		Eventually(func() error {
			_, err := os.Stat(socketPath)
			return err
		}, "5s", "100ms").Should(Succeed())

		// invalid requests are rejected
		for _, badBody := range []string{
			`{"config":""}`,
			`{"config":"client","nope":true}`,
		} {
			status, _ := helperRequest(socketPath, http.MethodPost, "/openvpn/start", []byte(badBody))
			Expect(status).To(Equal(http.StatusBadRequest))
		}

		// a config that exhausts its retries fails the start
		status, body := helperRequest(socketPath, http.MethodPost, "/openvpn/start",
			mustJSON(helper.OpenVPNStartRequest{
				Config: openVPNConfig(1, credsPath), Username: "user", Password: "pass",
			}))
		Expect(status).To(Equal(http.StatusInternalServerError), body)
		Expect(body).To(ContainSubstring("exited with error"))
		_, body = helperRequest(socketPath, http.MethodGet, "/openvpn/status", nil)
		Expect(body).To(ContainSubstring(`"status":"error"`))

		// a retrying start reports progress through the status endpoint
		startStatus := make(chan int, 1)
		go func() {
			status, _ := helperRequest(socketPath, http.MethodPost, "/openvpn/start",
				mustJSON(helper.OpenVPNStartRequest{
					Config: openVPNConfig(9, credsPath), Username: "user", Password: "pass",
				}))
			startStatus <- status
		}()
		Eventually(func() string {
			_, body := helperRequest(socketPath, http.MethodGet, "/openvpn/status", nil)
			return body
		}, "10s", "200ms").Should(Or(
			ContainSubstring(`"status":"connecting"`),
			ContainSubstring(`"status":"reconnecting"`),
		))

		status, body = helperRequest(socketPath, http.MethodPost, "/openvpn/stop", nil)
		Expect(status).To(Equal(http.StatusOK), body)
		Eventually(func() string {
			_, body := helperRequest(socketPath, http.MethodGet, "/openvpn/status", nil)
			return body
		}, "10s", "200ms").Should(ContainSubstring(`"status":"disconnected"`))
		Eventually(startStatus).Should(Receive(Equal(http.StatusInternalServerError)))
	})
})

func mustRead(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}
