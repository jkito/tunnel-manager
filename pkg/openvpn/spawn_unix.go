//go:build linux || darwin

package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
)

func checkBinary() error {
	if _, err := exec.LookPath("openvpn"); err != nil {
		return ErrBinaryNotFound
	}
	return nil
}

type process struct {
	cmd     *exec.Cmd
	stdout  io.ReadCloser
	stderr  io.ReadCloser
	pidfile string // set when this side owns the pidfile
}

// startProcess spawns openvpn: directly when already privileged, or
// through the bitmask-root helper (polkit) otherwise. Either way the
// management interface stays connected to this process.
func startProcess(ctx context.Context, args []string) (*process, error) {
	if os.Geteuid() == 0 {
		return startDirect(ctx, args)
	}
	return startPrivileged(ctx, args)
}

func startDirect(ctx context.Context, args []string) (*process, error) {
	cmd := exec.CommandContext(ctx, "openvpn", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd: cmd, stdout: stdout, stderr: stderr}
	// running privileged ourselves: stand in for the helper wrapper
	if err := os.WriteFile(PidfilePath(), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err == nil {
		p.pidfile = PidfilePath()
	}
	return p, nil
}

// startPrivileged asks bitmask-root, through polkit, to start openvpn
// with our arguments. The wrapper relays openvpn's output and owns the
// pidfile. Killing the pkexec chain does not reach openvpn: the
// management SIGTERM is the primary stop path.
func startPrivileged(ctx context.Context, args []string) (*process, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("openvpn: unprivileged start is not supported on %s yet", runtime.GOOS)
	}
	if len(args) < 2 || args[0] != "--config" {
		return nil, fmt.Errorf("openvpn: bad process args")
	}
	argv := []string{bitmaskRootPath(), "openvpn", "start",
		"--config", args[1], "--pidfile", PidfilePath(), "--"}
	argv = append(argv, args[2:]...)

	cmd := exec.CommandContext(ctx, "pkexec", argv...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("openvpn: launching bitmask-root: %w", err)
	}
	return &process{cmd: cmd, stdout: stdout, stderr: stderr}, nil
}

// bitmaskRootPath resolves the privileged helper binary; keep the env
// name in sync with the helper package.
func bitmaskRootPath() string {
	if p := os.Getenv("TUNNEL_MANAGER_BITMASK_ROOT"); p != "" {
		return p
	}
	return "/usr/sbin/bitmask-root"
}

func (p *process) Pid() int { return p.cmd.Process.Pid }

func (p *process) Kill() error { return p.cmd.Process.Kill() }

// watch pipes the process output into sendLog and blocks until the
// process exits, returning its exit error.
func (p *process) watch(sendLog func(string)) error {
	var wg sync.WaitGroup
	for _, r := range []io.ReadCloser{p.stdout, p.stderr} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scanner := bufio.NewScanner(r)
			for scanner.Scan() {
				sendLog(scanner.Text())
			}
		}()
	}
	wg.Wait()
	return p.cmd.Wait()
}
