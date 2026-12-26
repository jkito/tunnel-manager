//go:build windows

package live

import (
	"context"
	"net/netip"
	"os"
	"os/exec"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"0xacab.org/leap/tunnel-manager/pkg/helper"
	"0xacab.org/leap/tunnel-manager/pkg/openvpn"
)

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

	// the windows firewall driver is not implemented yet, so there is
	// no killswitch here: this spec exercises the interactive service,
	// the helper service and the openvpn lifecycle over the helper API
	It("runs the tunnel through the helper service", func() {
		ctx := context.Background()
		hostIP := egressIP()
		Expect(hostIP).NotTo(BeEmpty(), "need direct internet access to run the live spec")

		// the helper service is installed by CI; make sure it runs
		_ = exec.Command(bitmaskRoot, "service", "start").Run()
		Eventually(func() error {
			_, err := os.Stat(helper.DefaultSocketPath)
			return err
		}, "15s", "500ms").Should(Succeed())

		client := helper.NewUnixClient(helper.DefaultSocketPath)

		// the tunnel comes up through the interactive service
		Expect(client.OpenVPNStart(ctx, helper.OpenVPNStartRequest{Config: liveConfig})).To(Succeed())
		status, err := client.OpenVPNStatus(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(status).To(Equal("connected"))

		// traffic egresses through the VPN
		Eventually(func() string {
			return egressIP()
		}, "30s", "2s").ShouldNot(Equal(hostIP))

		Expect(client.OpenVPNStop(ctx)).To(Succeed())
		Eventually(func() (string, error) {
			return client.OpenVPNStatus(ctx)
		}, "10s", "500ms").Should(Equal("disconnected"))
	})
})
