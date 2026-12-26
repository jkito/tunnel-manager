package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestE2E(t *testing.T) {
	if os.Getenv("TUNNEL_MANAGER_E2E_CHILD") == "1" {
		RegisterFailHandler(Fail)
		RunSpecs(t, "Tunnel Manager E2E Suite")
		return
	}

	if runtime.GOOS != "linux" {
		t.Skip("e2e: linux only")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("e2e: unshare not found")
	}

	binDir := t.TempDir()
	for _, target := range []struct{ name, pkg string }{
		{"bitmask-root", "../cmd/bitmask-root"},
		{"tunnel-manager", "../cmd/tunnel-manager"},
	} {
		out, err := exec.Command("go", "build", "-o", filepath.Join(binDir, target.name), target.pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("e2e: building %s: %v\n%s", target.name, err, out)
		}
	}

	child := exec.Command("unshare", namespaceFlag(), os.Args[0], "-test.v")
	child.Env = append(os.Environ(),
		"TUNNEL_MANAGER_E2E_CHILD=1",
		"TUNNEL_MANAGER_BIN_DIR="+binDir,
	)
	out, err := child.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "[FAILED]") {
			t.Fatalf("e2e suite failed: %v\n%s", err, out)
		}
		t.Skipf("e2e: cannot run in a network namespace: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func namespaceFlag() string {
	if os.Geteuid() == 0 {
		return "-n"
	}
	return "-rn"
}
