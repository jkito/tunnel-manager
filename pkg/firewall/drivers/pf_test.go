package drivers

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("pf driver", func() {
	It("renders the reference ruleset", func() {
		expected, err := os.ReadFile(filepath.Join("testdata", "bitmask.pf.conf"))
		Expect(err).NotTo(HaveOccurred())

		var lines []string
		for _, line := range strings.Split(string(expected), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "default_device") {
				continue
			}
			lines = append(lines, line)
		}
		Expect(pfRules()).To(Equal(strings.Join(lines, "\n") + "\n"))
	})
})
