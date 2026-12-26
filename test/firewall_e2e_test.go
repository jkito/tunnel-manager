package test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"0xacab.org/leap/tunnel-manager/pkg/helper"
)

func binPath(name string) string {
	return filepath.Join(os.Getenv("TUNNEL_MANAGER_BIN_DIR"), name)
}

func output(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "%s", out)
	return string(out)
}

var _ = Describe("Firewall", Ordered, func() {
	BeforeAll(func() {
		if os.Getenv("TUNNEL_MANAGER_E2E_CHILD") != "1" || os.Geteuid() != 0 {
			Skip("runs inside the network namespace harness")
		}
		Expect(exec.Command("ip", "link", "set", "lo", "up").Run()).To(Succeed())
		Expect(exec.Command("ip", "route", "replace", "default", "dev", "lo").Run()).To(Succeed())
	})

	It("applies and removes the VPN policy through the one-shot CLI", func() {
		root := binPath("bitmask-root")

		Expect(exec.Command(root, "firewall", "start", "1.2.3.4").Run()).To(Succeed())

		filter := output("iptables", "-S")
		Expect(filter).To(ContainSubstring("-N bitmask"))
		Expect(filter).To(ContainSubstring("-A OUTPUT -j bitmask"))
		Expect(filter).To(ContainSubstring("-d 1.2.3.4"))
		Expect(filter).To(ContainSubstring("-o lo -j REJECT"))

		nat := output("iptables", "-t", "nat", "-S")
		Expect(nat).To(ContainSubstring("-j DNAT --to-destination 10.41.0.1:53"))
		Expect(nat).To(ContainSubstring("-j MASQUERADE"))

		Expect(output("ip6tables", "-S")).To(ContainSubstring("-A OUTPUT -j bitmask"))

		Expect(exec.Command(root, "firewall", "isup").Run()).To(Succeed())

		Expect(exec.Command(root, "firewall", "stop").Run()).To(Succeed())
		Expect(output("iptables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(output("ip6tables", "-S")).NotTo(ContainSubstring("bitmask"))
		Expect(output("iptables", "-t", "nat", "-S")).NotTo(ContainSubstring("bitmask"))

		err := exec.Command(root, "firewall", "isup").Run()
		var exitErr *exec.ExitError
		Expect(errors.As(err, &exitErr)).To(BeTrue())
		Expect(exitErr.ExitCode()).To(Equal(1))
	})

	It("applies the VPN policy through the nftables driver", func() {
		root := binPath("bitmask-root")

		Expect(exec.Command(root, "firewall", "start", "--driver", "nftables", "1.2.3.4").Run()).To(Succeed())

		filter := output("nft", "list", "table", "inet", "bitmask")
		Expect(filter).To(ContainSubstring("bitmask_gateways"))
		Expect(filter).To(ContainSubstring("1.2.3.4"))
		Expect(output("nft", "list", "table", "ip", "bitmask_nat")).To(ContainSubstring("dnat"))

		Expect(exec.Command(root, "firewall", "isup", "--driver", "nftables").Run()).To(Succeed())

		Expect(exec.Command(root, "firewall", "stop", "--driver", "nftables").Run()).To(Succeed())
		Expect(exec.Command("nft", "list", "table", "inet", "bitmask").Run()).NotTo(Succeed())
		Expect(exec.Command("nft", "list", "table", "ip", "bitmask_nat").Run()).NotTo(Succeed())
	})

	It("manages the firewall over the helper socket", func() {
		socketPath := filepath.Join(GinkgoT().TempDir(), "helper.sock")
		ctx, cancel := context.WithCancel(context.Background())
		var serveOut bytes.Buffer
		serve := exec.CommandContext(ctx, binPath("bitmask-root"), "serve", "--socket", socketPath)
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

		status, body := helperRequest(socketPath, http.MethodPost, "/firewall/start",
			mustJSON(helper.StartRequest{Gateways: []string{"1.2.3.4"}}))
		Expect(status).To(Equal(http.StatusOK), body)

		Expect(output("iptables", "-S", "bitmask")).To(SatisfyAll(
			ContainSubstring("1.2.3.4"),
			ContainSubstring("-o lo"),
		))

		status, body = helperRequest(socketPath, http.MethodGet, "/firewall/status", nil)
		Expect(status).To(Equal(http.StatusOK), body)
		Expect(body).To(ContainSubstring(`"up":true`))

		status, body = helperRequest(socketPath, http.MethodPost, "/firewall/stop", nil)
		Expect(status).To(Equal(http.StatusOK), body)
		Expect(output("iptables", "-S")).NotTo(ContainSubstring("bitmask"))

		for _, badBody := range []string{
			`{"gateways":["::1"]}`,
			`{"gateways":["1.2.3.4"],"nope":true}`,
		} {
			status, _ := helperRequest(socketPath, http.MethodPost, "/firewall/start", []byte(badBody))
			Expect(status).To(Equal(http.StatusBadRequest))
		}
	})
})
