//go:build linux

package helper

import (
	"context"
	"errors"
	"os"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
)

const DefaultBinaryPath = "/usr/sbin/bitmask-root"

var errUnsupported = errors.New("helper: not supported")

type polkitClient struct {
	binary string
	runner firewall.Runner
}

func NewClient() Client {
	binary := DefaultBinaryPath
	// keep the env name in sync with the openvpn package
	if p := os.Getenv("TUNNEL_MANAGER_BITMASK_ROOT"); p != "" {
		binary = p
	}
	return &polkitClient{binary: binary, runner: firewall.ExecRunner{}}
}

// run invokes bitmask-root, through polkit unless already privileged.
func (c *polkitClient) run(ctx context.Context, args ...string) error {
	argv := append([]string{c.binary}, args...)
	if os.Geteuid() != 0 {
		argv = append([]string{"pkexec"}, argv...)
	}
	return c.runner.Run(ctx, firewall.Command{Name: argv[0], Args: argv[1:]})
}

func (c *polkitClient) Start(ctx context.Context, req StartRequest) error {
	args := []string{"firewall", "start"}
	if req.Nameserver != "" {
		args = append(args, "--nameserver", req.Nameserver)
	}
	args = append(args, req.Gateways...)
	return c.run(ctx, args...)
}

func (c *polkitClient) Stop(ctx context.Context) error {
	return c.run(ctx, "firewall", "stop")
}

func (c *polkitClient) Status(ctx context.Context) (bool, error) {
	err := c.run(ctx, "firewall", "isup")
	switch firewall.ExitCode(err) {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, err
	}
}

// the openvpn process is started by the tunnel-manager library itself
// (the management interface stays with the caller); only stopping it
// goes through the helper
func (c *polkitClient) OpenVPNStart(context.Context, OpenVPNStartRequest) error {
	return errUnsupported
}

func (c *polkitClient) OpenVPNStop(ctx context.Context) error {
	return c.run(ctx, "openvpn", "stop")
}

func (c *polkitClient) OpenVPNStatus(context.Context) (string, error) {
	return "", errUnsupported
}
