// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// firewalld uses Rule, Chain (except Type/Priority), Jump and Set (expands
// DestSet) through --direct; it ignores Plan.DefaultDevice.
package drivers

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

type firewalldDriver struct {
	baseDriver
	runner Runner
}

func newFirewalld(r Runner) Driver {
	if r == nil {
		r = ExecRunner{}
	}
	return &firewalldDriver{runner: r}
}

func (d *firewalldDriver) Name() string { return "firewalld" }

func (d *firewalldDriver) IsAvailable() bool {
	if !hasBinary("firewall-cmd") {
		return false
	}
	return exec.Command(resolveBinary("firewall-cmd"), "--state").Run() == nil
}

func (d *firewalldDriver) Apply(ctx context.Context, plan rules.Plan) error {
	// shortcut: a firewalld reload drops runtime --direct rules; reapply after reload.
	if err := d.clear(ctx); err != nil {
		return err
	}

	sets := plan.Sets
	for _, chain := range plan.Chains {
		if chain.Hook != "" {
			continue
		}
		for _, family := range families(chain.Family) {
			args := []string{"--direct", "--add-chain", familyName(family), tableName(chain.Table), chain.Name}
			if err := d.runner.Run(ctx, Command{Name: "firewall-cmd", Args: args}); err != nil {
				return err
			}
		}
	}

	for _, jump := range plan.Jumps {
		for _, family := range families(jump.Family) {
			args := []string{"--direct", "--add-rule", familyName(family), tableName(jump.Table), builtinChainName(jump.From), "0", "-j", jump.To}
			if err := d.runner.Run(ctx, Command{Name: "firewall-cmd", Args: args}); err != nil {
				return err
			}
		}
	}

	positions := map[string]int{}
	for _, rule := range plan.Rules {
		if !rule.Enabled {
			continue
		}
		expanded, err := expandRule(rule, sets)
		if err != nil {
			return err
		}
		for _, expandedRule := range expanded {
			for _, family := range families(expandedRule.Family) {
				chain := expandedRule.Chain
				if chain == "" {
					chain = builtinChain(expandedRule.Direction)
				}
				key := familyName(family) + " " + tableName(expandedRule.Table) + " " + chain
				position := positions[key]
				positions[key] = position + 1

				args := []string{"--direct", "--add-rule", familyName(family), tableName(expandedRule.Table), chain, strconv.Itoa(position)}
				args = append(args, iptablesRuleArgs(expandedRule)...)
				if err := d.runner.Run(ctx, Command{Name: "firewall-cmd", Args: args}); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func (d *firewalldDriver) Stop(ctx context.Context) error {
	if err := d.clear(ctx); err != nil {
		return err
	}
	up, err := d.Status(ctx)
	if err != nil {
		return err
	}
	if up {
		return fmt.Errorf("firewalld: firewall still up")
	}
	return nil
}

func (d *firewalldDriver) Status(ctx context.Context) (bool, error) {
	out, err := d.runner.Output(ctx, Command{Name: "firewall-cmd", Args: []string{"--direct", "--get-all-chains"}})
	if err != nil {
		return false, err
	}
	return strings.Contains(string(out), "ipv4 filter bitmask") ||
		strings.Contains(string(out), "ipv4 nat bitmask"), nil
}

func (d *firewalldDriver) Enable() error {
	return d.runner.Run(context.Background(), Command{Name: "firewall-cmd", Args: []string{"--state"}})
}

func (d *firewalldDriver) Disable() error {
	return ErrUnsupported
}

func (d *firewalldDriver) AllowPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) DenyPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) AllowSource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) DenySource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) AllowForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Allow, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) DenyForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Deny, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *firewalldDriver) AddRule(rule rules.Rule) error {
	return applyRule(d, rule)
}

func (d *firewalldDriver) Reset() error {
	return d.Stop(context.Background())
}

func (d *firewalldDriver) clear(ctx context.Context) error {
	jumps := []struct {
		family rules.Family
		table  rules.Table
		from   string
		to     string
	}{
		{rules.IPv4, rules.Filter, "OUTPUT", filterChain},
		{rules.IPv4, rules.Filter, "OUTPUT", genericChain},
		{rules.IPv4, rules.Filter, "INPUT", genericChain},
		{rules.IPv4, rules.Filter, "FORWARD", genericChain},
		{rules.IPv6, rules.Filter, "OUTPUT", filterChain},
		{rules.IPv6, rules.Filter, "OUTPUT", genericChain},
		{rules.IPv6, rules.Filter, "INPUT", genericChain},
		{rules.IPv6, rules.Filter, "FORWARD", genericChain},
		{rules.IPv4, rules.NAT, "OUTPUT", filterChain},
		{rules.IPv4, rules.NAT, "OUTPUT", genericChain},
		{rules.IPv4, rules.NATPostrouting, "POSTROUTING", postroutingChain},
		{rules.IPv4, rules.NATPostrouting, "POSTROUTING", genericChain},
	}
	for _, jump := range jumps {
		args := []string{"--direct", "--remove-rule", familyName(jump.family), tableName(jump.table), jump.from, "0", "-j", jump.to}
		if err := d.ignoreMissing(ctx, args); err != nil {
			return err
		}
	}

	for _, family := range []rules.Family{rules.IPv4, rules.IPv6} {
		for _, chain := range []string{filterChain, genericChain} {
			args := []string{"--direct", "--remove-chain", familyName(family), "filter", chain}
			if err := d.ignoreMissing(ctx, args); err != nil {
				return err
			}
		}
	}
	for _, chain := range []string{filterChain, postroutingChain, genericChain} {
		args := []string{"--direct", "--remove-chain", "ipv4", "nat", chain}
		if err := d.ignoreMissing(ctx, args); err != nil {
			return err
		}
	}
	return nil
}

func (d *firewalldDriver) ignoreMissing(ctx context.Context, args []string) error {
	err := d.runner.Run(ctx, Command{Name: "firewall-cmd", Args: args})
	if err != nil && (ExitCode(err) == 1 || ExitCode(err) == 2) {
		return nil
	}
	return err
}

func familyName(family rules.Family) string {
	if family == rules.IPv6 {
		return "ipv6"
	}
	return "ipv4"
}

func tableName(table rules.Table) string {
	if table == rules.NAT || table == rules.NATPostrouting {
		return "nat"
	}
	return "filter"
}
