// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// pf uses only Plan.DefaultDevice and the bitmask_gateways Set; it ignores
// Chains, Jumps and Rules because the anchor rules are fixed.
package drivers

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

const (
	pfAnchor = "com.apple/250.BitmaskFirewall"
	pfTable  = "bitmask_gateways"
)

var interfaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type pfDriver struct {
	baseDriver
	runner Runner
}

func newPF(r Runner) Driver {
	if r == nil {
		r = ExecRunner{}
	}
	return &pfDriver{runner: r}
}

func (d *pfDriver) Name() string { return "pf" }

func (d *pfDriver) IsAvailable() bool { return hasBinary("pfctl") }

func (d *pfDriver) Apply(ctx context.Context, plan rules.Plan) error {
	device := plan.DefaultDevice
	if !interfaceNamePattern.MatchString(device) {
		return fmt.Errorf("firewall: invalid default device %q", device)
	}
	elements := setElements(plan.Sets, pfTable)
	if elements == nil {
		return fmt.Errorf("firewall: set %q not found", pfTable)
	}

	if err := d.flush(ctx); err != nil {
		return err
	}
	if err := d.Enable(); err != nil {
		return err
	}

	ruleset := pfRules()
	args := []string{"-D", "default_device=" + device, "-a", pfAnchor, "-f", "-"}
	if err := d.runner.Run(ctx, Command{Name: "pfctl", Args: args, Stdin: []byte(ruleset)}); err != nil {
		return err
	}

	for _, element := range elements {
		args := []string{"-a", pfAnchor, "-t", pfTable, "-T", "add", element}
		if err := d.runner.Run(ctx, Command{Name: "pfctl", Args: args}); err != nil {
			return err
		}
	}
	return nil
}

func (d *pfDriver) Stop(ctx context.Context) error {
	if err := d.flush(ctx); err != nil {
		return err
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		up, err := d.Status(ctx)
		if err != nil {
			return err
		}
		if !up {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pf: firewall still up")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (d *pfDriver) Status(ctx context.Context) (bool, error) {
	out, err := d.runner.Output(ctx, Command{Name: "pfctl", Args: []string{"-a", pfAnchor, "-sr"}})
	if err != nil {
		if ExitCode(err) == 1 {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func (d *pfDriver) Enable() error {
	err := d.runner.Run(context.Background(), Command{Name: "pfctl", Args: []string{"-e"}})
	if err != nil && ExitCode(err) == 1 {
		return nil
	}
	return err
}

func (d *pfDriver) Disable() error {
	return d.runner.Run(context.Background(), Command{Name: "pfctl", Args: []string{"-d"}})
}

func (d *pfDriver) Reset() error { return d.Stop(context.Background()) }

func (d *pfDriver) flush(ctx context.Context) error {
	commands := [][]string{
		{"-a", pfAnchor, "-F", "all"},
		{"-a", pfAnchor, "-t", pfTable, "-T", "delete"},
	}
	for _, args := range commands {
		err := d.runner.Run(ctx, Command{Name: "pfctl", Args: args})
		if err != nil && ExitCode(err) != 1 {
			return err
		}
	}
	return nil
}

func pfRules() string {
	return `set block-policy drop
scrub in all
set skip on lo0
antispoof for $default_device
block out on $default_device all
pass out on $default_device to <bitmask_gateways>
pass out on $default_device to $default_device:network
block out proto udp to any port 53
pass out proto udp to <bitmask_gateways> port 53
`
}
