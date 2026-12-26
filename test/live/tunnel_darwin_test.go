//go:build darwin

package live

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
	"0xacab.org/leap/tunnel-manager/pkg/helper"
	"0xacab.org/leap/tunnel-manager/pkg/openvpn"
)

// keep in sync with the pf driver
const pfAnchor = "com.apple/250.BitmaskFirewall"

var (
	bitmaskRoot string
	liveConfig  string
)

var _ = Describe("TunnelManager against the live gateway", Ordered, func() {
	BeforeAll(func() {
		_, bitmaskRoot = liveBinPaths()
		mustBin(bitmaskRoot)

		config, err := openvpn.BuildConfig(openvpn.Gateway{
			IP:       netip.MustParseAddr(liveGatewayIP),
			Port:     liveGatewayPort,
			Protocol: liveProtocol,
		}, fetchCertBlob())
		Expect(err).NotTo(HaveOccurred())
		liveConfig = string(config)
	})

	It("runs the tunnel through the helper socket", func() {
		ctx := context.Background()
		hostIP := egressIP()
		Expect(hostIP).NotTo(BeEmpty(), "need direct internet access to run the live spec")
		utunsBefore := utunCount()

		// the privileged helper, sudo'd with our PATH so it finds
		// openvpn; the socket is chowned to this user so the peer
		// credential check passes
		socketPath := filepath.Join(GinkgoT().TempDir(), "helper.sock")
		serve := exec.Command("sudo", "-n", "env",
			"PATH="+os.Getenv("PATH"),
			bitmaskRoot, "serve", "--socket", socketPath,
			"--socket-uid", strconv.Itoa(os.Getuid()))
		var serveOut bytes.Buffer
		serve.Stdout = &serveOut
		serve.Stderr = &serveOut
		Expect(serve.Start()).To(Succeed())
		DeferCleanup(func() {
			// hard teardown: whatever failed, restore the host
			_ = exec.Command("sudo", "-n", "pfctl", "-a", pfAnchor, "-F", "all").Run()
			_ = exec.Command("sudo", "-n", "kill", strconv.Itoa(serve.Process.Pid)).Run()
			_, _ = serve.Process.Wait()
			if serveOut.Len() > 0 {
				GinkgoT().Logf("helper output:\n%s", serveOut.String())
			}
		})
		Eventually(func() error {
			_, err := os.Stat(socketPath)
			return err
		}, "10s", "200ms").Should(Succeed())

		client := helper.NewUnixClient(socketPath)

		// the pf policy comes up for the gateway and the VPN DNS
		Expect(client.Start(ctx, helper.StartRequest{
			Gateways:   []string{liveGatewayIP},
			Nameserver: firewall.NameserverUDP,
		})).To(Succeed())
		table := output("sudo", "-n", "pfctl", "-a", pfAnchor, "-t", "bitmask_gateways", "-T", "show")
		Expect(table).To(ContainSubstring(liveGatewayIP))
		Expect(table).To(ContainSubstring(firewall.NameserverUDP))
		Expect(output("sudo", "-n", "pfctl", "-a", pfAnchor, "-sr")).To(ContainSubstring("bitmask_gateways"))

		// the tunnel comes up through the helper session
		Expect(client.OpenVPNStart(ctx, helper.OpenVPNStartRequest{Config: liveConfig})).To(Succeed())
		status, err := client.OpenVPNStatus(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(status).To(Equal("connected"))

		// the utun interface is up and traffic egresses through the VPN
		Eventually(utunCount, "10s", "500ms").Should(BeNumerically(">", utunsBefore))
		Eventually(func() string {
			return egressIP()
		}, "30s", "2s").ShouldNot(Equal(hostIP))

		// direct traffic outside the tunnel is dropped
		physDev := routeInterface(liveGatewayIP)
		direct := exec.Command("curl", "-s", "--max-time", "5", "--interface", physDev, blockedURL)
		Expect(direct.Run()).NotTo(Succeed(), "traffic outside the tunnel should be dropped")

		// teardown through the helper
		Expect(client.OpenVPNStop(ctx)).To(Succeed())
		Expect(client.Stop(ctx)).To(Succeed())
		Eventually(func() (bool, error) {
			return client.Status(ctx)
		}, "10s", "500ms").Should(BeFalse())
		Eventually(utunCount, "10s", "500ms").Should(Equal(utunsBefore))
		Eventually(func() string {
			return egressIP()
		}, "30s", "2s").Should(Equal(hostIP))
	})
})

// routeInterface returns the interface the route to the gateway uses.
func routeInterface(ip string) string {
	out := output("route", "-n", "get", ip)
	match := regexp.MustCompile(`interface: (\S+)`).FindStringSubmatch(out)
	ExpectWithOffset(1, match).To(HaveLen(2), "no interface in %q", out)
	return match[1]
}

// utunCount counts macOS utun interfaces; the system keeps a few of
// its own, so the tunnel is a delta.
func utunCount() int {
	out, err := exec.Command("ifconfig").Output()
	if err != nil {
		return 0
	}
	return len(regexp.MustCompile(`utun\d+:`).FindAllString(string(out), -1))
}
