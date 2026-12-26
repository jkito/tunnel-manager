package firewall

import (
	"net/netip"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("options", func() {
	It("fills in defaults", func() {
		opts, err := normalize(Options{Gateways: []netip.Addr{netip.MustParseAddr("1.2.3.4")}})
		Expect(err).NotTo(HaveOccurred())
		Expect(opts.Nameserver.String()).To(Equal(NameserverTCP))
		Expect(opts.AllowIPv4File).To(Equal(defaultIPv4AllowFile))
		Expect(opts.AllowIPv6File).To(Equal(defaultIPv6AllowFile))
	})

	It("rejects empty gateway lists", func() {
		_, err := normalize(Options{})
		Expect(err).To(MatchError(ContainSubstring("at least one gateway")))
	})

	It("rejects non-IPv4 gateways and nameservers", func() {
		_, err := normalize(Options{Gateways: []netip.Addr{netip.MustParseAddr("::1")}})
		Expect(err).To(MatchError(ContainSubstring("not IPv4")))

		_, err = normalize(Options{
			Gateways:   []netip.Addr{netip.MustParseAddr("1.2.3.4")},
			Nameserver: netip.MustParseAddr("::1"),
		})
		Expect(err).To(MatchError(ContainSubstring("nameserver must be IPv4")))
	})

	It("reads only private addresses from allow files", func() {
		path := filepath.Join(GinkgoT().TempDir(), "ipv4.allow")
		Expect(os.WriteFile(path, []byte("192.168.1.10\n8.8.8.8\n10.0.0.5\n"), 0o644)).To(Succeed())

		addresses, err := readAllowFile(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(addresses).To(ConsistOf(
			netip.MustParseAddr("192.168.1.10"),
			netip.MustParseAddr("10.0.0.5"),
		))
	})

	It("tolerates missing allow files", func() {
		addresses, err := readAllowFile(filepath.Join(GinkgoT().TempDir(), "missing"))
		Expect(err).NotTo(HaveOccurred())
		Expect(addresses).To(BeEmpty())
	})
})
