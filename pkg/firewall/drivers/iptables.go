// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// iptables uses Rule, Chain (except Type/Priority), Jump, Set (expands DestSet)
// and Rule.OutInterface; it ignores Plan.DefaultDevice.
package drivers

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

const (
	filterChain      = "bitmask"
	postroutingChain = "bitmask_postrouting"
	genericChain     = "gofirewall"
)

type iptablesDriver struct {
	baseDriver
	runner Runner
}

func newIPTables(r Runner) Driver {
	if r == nil {
		r = ExecRunner{}
	}
	return &iptablesDriver{runner: r}
}

func (d *iptablesDriver) Name() string { return "iptables" }

func (d *iptablesDriver) IsAvailable() bool {
	return hasBinary("iptables") && hasBinary("ip6tables")
}

func (d *iptablesDriver) Apply(ctx context.Context, plan rules.Plan) error {
	if err := d.clear(ctx); err != nil {
		return err
	}

	for _, chain := range plan.Chains {
		if chain.Hook != "" {
			continue
		}
		for _, family := range families(chain.Family) {
			if err := d.runner.Run(ctx, iptablesCommand(family, chain.Table, "-N", chain.Name)); err != nil {
				return err
			}
		}
	}

	for _, jump := range plan.Jumps {
		for _, family := range families(jump.Family) {
			args := []string{"-I", builtinChainName(jump.From), "1", "-j", jump.To}
			if err := d.runner.Run(ctx, iptablesCommand(family, jump.Table, args...)); err != nil {
				return err
			}
		}
	}

	for _, rule := range plan.Rules {
		if !rule.Enabled {
			continue
		}
		expanded, err := expandRule(rule, plan.Sets)
		if err != nil {
			return err
		}
		for _, expandedRule := range expanded {
			for _, family := range families(expandedRule.Family) {
				chain := expandedRule.Chain
				if chain == "" {
					chain = builtinChain(expandedRule.Direction)
				}
				args := append([]string{"-A", chain}, iptablesRuleArgs(expandedRule)...)
				if err := d.runner.Run(ctx, iptablesCommand(family, expandedRule.Table, args...)); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func (d *iptablesDriver) Stop(ctx context.Context) error {
	if err := d.clear(ctx); err != nil {
		return err
	}
	up, err := d.Status(ctx)
	if err != nil {
		return err
	}
	if up {
		return fmt.Errorf("iptables: firewall still up")
	}
	return nil
}

func (d *iptablesDriver) Status(ctx context.Context) (bool, error) {
	up := false
	for _, name := range []string{"iptables", "ip6tables"} {
		_, err := d.runner.Output(ctx, Command{Name: name, Args: []string{"-L", filterChain, "-n"}})
		if err == nil {
			up = true
		} else if ExitCode(err) != 1 {
			return false, err
		}
	}
	return up, nil
}

func (d *iptablesDriver) Enable() error {
	return d.runner.Run(context.Background(), Command{Name: "iptables", Args: []string{"-P", "INPUT", "ACCEPT"}})
}

func (d *iptablesDriver) Disable() error {
	return d.runner.Run(context.Background(), Command{Name: "iptables", Args: []string{"-P", "INPUT", "DROP"}})
}

func (d *iptablesDriver) SetDefaultPolicy(direction rules.Direction, action rules.Action) error {
	target := actionTarget(action)
	chain := builtinChain(direction)
	return d.runner.Run(context.Background(), Command{Name: "iptables", Args: []string{"-P", chain, target}})
}

func (d *iptablesDriver) AllowPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) DenyPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) AllowSource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) DenySource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) AllowForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Allow, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) DenyForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Deny, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *iptablesDriver) AddRule(rule rules.Rule) error {
	return applyRule(d, rule)
}

func (d *iptablesDriver) RemoveRule(rule rules.Rule) error {
	chain := rule.Chain
	if chain == "" {
		chain = builtinChain(rule.Direction)
	}
	args := append([]string{"-D", chain}, iptablesRuleArgs(rule)...)
	return d.runner.Run(context.Background(), iptablesCommand(rule.Family, rule.Table, args...))
}

func (d *iptablesDriver) ListRules() ([]rules.Rule, error) {
	var result []rules.Rule
	for _, family := range []rules.Family{rules.IPv4, rules.IPv6} {
		name := "iptables"
		if family == rules.IPv6 {
			name = "ip6tables"
		}
		out, err := d.runner.Output(context.Background(), Command{Name: name, Args: []string{"-S"}})
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-A ") {
				result = append(result, rules.Rule{Family: family, Enabled: true, Comment: line})
			}
		}
	}
	return result, nil
}

func (d *iptablesDriver) Reset() error {
	return d.Stop(context.Background())
}

func (d *iptablesDriver) clear(ctx context.Context) error {
	for _, family := range []rules.Family{rules.IPv4, rules.IPv6} {
		for _, chain := range []string{"OUTPUT", "INPUT", "FORWARD"} {
			for _, target := range []string{filterChain, genericChain} {
				if err := d.ignoreMissing(ctx, iptablesCommand(family, rules.Filter, "-D", chain, "-j", target)); err != nil {
					return err
				}
			}
		}
		for _, chain := range []string{filterChain, genericChain} {
			if err := d.ignoreMissing(ctx, iptablesCommand(family, rules.Filter, "-F", chain)); err != nil {
				return err
			}
			if err := d.ignoreMissing(ctx, iptablesCommand(family, rules.Filter, "-X", chain)); err != nil {
				return err
			}
		}
	}

	jumps := []struct{ from, to string }{
		{"OUTPUT", filterChain},
		{"OUTPUT", genericChain},
		{"POSTROUTING", postroutingChain},
		{"POSTROUTING", genericChain},
	}
	for _, jump := range jumps {
		if err := d.ignoreMissing(ctx, iptablesCommand(rules.IPv4, rules.NAT, "-D", jump.from, "-j", jump.to)); err != nil {
			return err
		}
	}
	for _, chain := range []string{filterChain, postroutingChain, genericChain} {
		if err := d.ignoreMissing(ctx, iptablesCommand(rules.IPv4, rules.NAT, "-F", chain)); err != nil {
			return err
		}
		if err := d.ignoreMissing(ctx, iptablesCommand(rules.IPv4, rules.NAT, "-X", chain)); err != nil {
			return err
		}
	}
	return nil
}

func (d *iptablesDriver) ignoreMissing(ctx context.Context, cmd Command) error {
	err := d.runner.Run(ctx, cmd)
	if err != nil && isMissingError(err) {
		return nil
	}
	return err
}

func isMissingError(err error) bool {
	if err == nil {
		return false
	}
	if ExitCode(err) == 1 {
		return true
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		message := strings.ToLower(exitErr.Stderr)
		return strings.Contains(message, "does not exist") ||
			strings.Contains(message, "no chain") ||
			strings.Contains(message, "no such file") ||
			strings.Contains(message, "bad rule") ||
			strings.Contains(message, "matching rule")
	}
	return false
}

func iptablesCommand(family rules.Family, table rules.Table, args ...string) Command {
	name := "iptables"
	if family == rules.IPv6 {
		name = "ip6tables"
	}
	full := tableArgs(table)
	full = append(full, args...)
	return Command{Name: name, Args: full}
}

func tableArgs(table rules.Table) []string {
	if table == rules.NAT || table == rules.NATPostrouting {
		return []string{"-t", "nat"}
	}
	return nil
}

func iptablesRuleArgs(rule rules.Rule) []string {
	var args []string
	if rule.SourceIP != "" {
		args = append(args, "-s", rule.SourceIP)
	}
	if rule.DestIP != "" {
		args = append(args, "-d", rule.DestIP)
	}
	if rule.Protocol != "" {
		args = append(args, "-p", string(rule.Protocol))
	}
	if rule.OutInterface != "" {
		args = append(args, "-o", rule.OutInterface)
	}
	if rule.Interface != "" {
		args = append(args, "-i", rule.Interface)
	}

	port := rule.DestPort
	if port == 0 {
		port = rule.Port
	}
	if port > 0 && rule.Protocol != "" {
		args = append(args, "--dport", strconv.Itoa(port))
	}

	switch rule.Action {
	case rules.Allow:
		args = append(args, "-j", "ACCEPT")
	case rules.Deny:
		args = append(args, "-j", "DROP")
	case rules.Reject:
		args = append(args, "-j", "REJECT")
	case rules.Return:
		args = append(args, "-j", "RETURN")
	case rules.DNAT:
		args = append(args, "-j", "DNAT", "--to-destination", rule.ToAddress)
	case rules.Masquerade:
		args = append(args, "-j", "MASQUERADE")
	case rules.Log:
		prefix := rule.Comment
		if prefix == "" {
			prefix = "bitmask denied: "
		}
		args = append(args, "-j", "LOG", "--log-prefix", prefix, "--log-level", "7")
	}

	return args
}

func expandRule(rule rules.Rule, sets []rules.Set) ([]rules.Rule, error) {
	if rule.DestSet == "" {
		return []rules.Rule{rule}, nil
	}
	elements := setElements(sets, rule.DestSet)
	if elements == nil {
		return nil, fmt.Errorf("firewall: set %q not found", rule.DestSet)
	}
	expanded := make([]rules.Rule, 0, len(elements))
	for _, element := range elements {
		r := rule
		r.DestIP = element
		r.DestSet = ""
		expanded = append(expanded, r)
	}
	return expanded, nil
}

func actionTarget(action rules.Action) string {
	switch action {
	case rules.Deny, rules.Reject:
		return "DROP"
	default:
		return "ACCEPT"
	}
}
