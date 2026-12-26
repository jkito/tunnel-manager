package drivers

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

type namedDriver struct {
	baseDriver
	name      string
	available bool
}

func (d namedDriver) Name() string      { return d.name }
func (d namedDriver) IsAvailable() bool { return d.available }

var _ = Describe("driver detection", func() {
	It("selects the first available driver", func() {
		driver, err := selectDriver([]Driver{
			namedDriver{name: "iptables", available: true},
			namedDriver{name: "nftables", available: true},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(driver.Name()).To(Equal("iptables"))
	})

	It("honors the preference order", func() {
		driver, err := selectDriver([]Driver{
			namedDriver{name: "iptables", available: true},
			namedDriver{name: "nftables", available: true},
		}, "nftables")
		Expect(err).NotTo(HaveOccurred())
		Expect(driver.Name()).To(Equal("nftables"))
	})

	It("returns ErrNoDriver without candidates", func() {
		_, err := selectDriver(nil)
		Expect(err).To(MatchError(ErrNoDriver))
	})
})
