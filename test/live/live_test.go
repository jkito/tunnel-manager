package live

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	liveGatewayIP   = "185.246.190.66"
	liveGatewayPort = 8081
	liveProtocol    = "udp"
	liveCertURL     = "https://beta.coopvpn.net/api/5/openvpn/cert"
	echoURL         = "https://api.ipify.org"
	blockedURL      = "http://1.1.1.1"
)

// liveBinPaths returns the tunnel-manager and bitmask-root binaries
// prebuilt by the Makefile for this platform.
func liveBinPaths() (tunnelManager, bitmaskRoot string) {
	dir := filepath.Join("..", "..", "bin", fmt.Sprintf("%s-%s", runtime.GOOS, runtime.GOARCH))
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	return filepath.Join(dir, "tunnel-manager"+suffix), filepath.Join(dir, "bitmask-root"+suffix)
}

// mustBin skips the suite when a binary has not been built.
func mustBin(paths ...string) {
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			Skip("live: " + filepath.Base(path) + " is not built: run make build")
		}
	}
}

// fetchCertBlob downloads the menshen openvpn cert material.
func fetchCertBlob() []byte {
	resp, err := http.Get(liveCertURL)
	Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusOK))
	blob, err := io.ReadAll(resp.Body)
	Expect(err).NotTo(HaveOccurred())
	Expect(string(blob)).To(ContainSubstring("BEGIN CERTIFICATE"))
	return blob
}

func output(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "%s", out)
	return string(out)
}

func curl(url string) string {
	out, err := exec.Command("curl", "-s", "--max-time", "20", url).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// egressIP reports the external address traffic leaves from, without
// needing DNS: macOS pf blocks the system resolver while connected.
func egressIP() string {
	trace := curl("https://1.1.1.1/cdn-cgi/trace")
	for _, line := range strings.Split(trace, "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimPrefix(line, "ip=")
		}
	}
	return ""
}
