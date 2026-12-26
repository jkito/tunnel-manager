// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// windows implements the generic rule API via netsh. Apply returns
// ErrUnsupported, so Family/Table/Chain/OutInterface/DestSet/ToAddress are
// unused by the VPN policy.
package drivers

import (
	"context"
	"fmt"
	"strings"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

type windowsDriver struct {
	baseDriver
	runner Runner
}

func newWindows(r Runner) Driver {
	if r == nil {
		r = ExecRunner{}
	}
	return &windowsDriver{runner: r}
}

func (d *windowsDriver) Name() string { return "windows" }

func (d *windowsDriver) IsAvailable() bool { return hasBinary("netsh") }

func (d *windowsDriver) Status(ctx context.Context) (bool, error) {
	out, err := d.runner.Output(ctx, Command{Name: "netsh", Args: []string{"advfirewall", "show", "allprofiles"}})
	if err != nil {
		return false, err
	}
	return strings.Contains(string(out), "ON"), nil
}

func (d *windowsDriver) Enable() error {
	return d.run(context.Background(), "advfirewall", "set", "allprofiles", "state", "on")
}

func (d *windowsDriver) Disable() error {
	return d.run(context.Background(), "advfirewall", "set", "allprofiles", "state", "off")
}

func (d *windowsDriver) SetDefaultPolicy(direction rules.Direction, action rules.Action) error {
	policy := "allowinbound,allowoutbound"
	switch direction {
	case rules.Inbound:
		policy = fmt.Sprintf("%s,allowoutbound", windowsAction(action))
	case rules.Outbound:
		policy = fmt.Sprintf("allowinbound,%s", windowsAction(action))
	default:
		return ErrUnsupported
	}
	return d.run(context.Background(), "advfirewall", "set", "allprofiles", "firewallpolicy", policy)
}

func (d *windowsDriver) AllowPort(port int, protocol rules.Protocol, comment string) error {
	return d.addPortRule(context.Background(), "allow", port, protocol, comment)
}

func (d *windowsDriver) DenyPort(port int, protocol rules.Protocol, comment string) error {
	return d.addPortRule(context.Background(), "block", port, protocol, comment)
}

func (d *windowsDriver) AllowSource(ip string, port int, protocol rules.Protocol, comment string) error {
	return d.addSourceRule(context.Background(), "allow", ip, port, protocol, comment)
}

func (d *windowsDriver) DenySource(ip string, port int, protocol rules.Protocol, comment string) error {
	return d.addSourceRule(context.Background(), "block", ip, port, protocol, comment)
}

func (d *windowsDriver) AllowForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return d.addForwardRule(context.Background(), "allow", source, dest, port, protocol, comment)
}

func (d *windowsDriver) DenyForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return d.addForwardRule(context.Background(), "block", source, dest, port, protocol, comment)
}

func (d *windowsDriver) AddRule(rule rules.Rule) error {
	ctx := context.Background()
	rule.Enabled = true
	dir := "in"
	if rule.Direction == rules.Outbound {
		dir = "out"
	}
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + windowsRuleName(rule),
		"dir=" + dir,
		"action=" + windowsAction(rule.Action),
	}
	if rule.Protocol != rules.ProtocolAny {
		args = append(args, "protocol="+windowsProtocol(rule.Protocol))
	}
	port := rule.DestPort
	if port == 0 {
		port = rule.Port
	}
	if port > 0 {
		args = append(args, fmt.Sprintf("localport=%d", port))
	}
	if rule.Direction == rules.Outbound && rule.DestIP != "" {
		args = append(args, "remoteip="+rule.DestIP)
	}
	if rule.Direction != rules.Outbound && rule.SourceIP != "" {
		args = append(args, "remoteip="+rule.SourceIP)
	}
	return d.run(ctx, args...)
}

func (d *windowsDriver) RemoveRule(rule rules.Rule) error {
	return d.run(context.Background(), "advfirewall", "firewall", "delete", "rule", "name="+windowsRuleName(rule))
}

func (d *windowsDriver) Reset() error {
	return d.run(context.Background(), "advfirewall", "reset")
}

func (d *windowsDriver) addPortRule(ctx context.Context, action string, port int, protocol rules.Protocol, comment string) error {
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		fmt.Sprintf("name=%s-port-%d-%s", action, port, windowsProtocol(protocol)),
		"dir=in",
		"action=" + action,
		"protocol=" + windowsProtocol(protocol),
		fmt.Sprintf("localport=%d", port),
	}
	if comment != "" {
		args = append(args, "description="+comment)
	}
	return d.run(ctx, args...)
}

func (d *windowsDriver) addSourceRule(ctx context.Context, action, ip string, port int, protocol rules.Protocol, comment string) error {
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		fmt.Sprintf("name=%s-source-%s-%d", action, ip, port),
		"dir=in",
		"action=" + action,
		"protocol=" + windowsProtocol(protocol),
		"remoteip=" + ip,
	}
	if port > 0 {
		args = append(args, fmt.Sprintf("localport=%d", port))
	}
	if comment != "" {
		args = append(args, "description="+comment)
	}
	return d.run(ctx, args...)
}

func (d *windowsDriver) addForwardRule(ctx context.Context, action, source, dest string, port int, protocol rules.Protocol, comment string) error {
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		fmt.Sprintf("name=%s-forward-%s-%s-%d", action, source, dest, port),
		"dir=in",
		"action=" + action,
		"protocol=" + windowsProtocol(protocol),
		"remoteip=" + source,
		"localip=" + dest,
	}
	if port > 0 {
		args = append(args, fmt.Sprintf("localport=%d", port))
	}
	if comment != "" {
		args = append(args, "description="+comment)
	}
	return d.run(ctx, args...)
}

func (d *windowsDriver) run(ctx context.Context, args ...string) error {
	return d.runner.Run(ctx, Command{Name: "netsh", Args: args})
}

func windowsAction(action rules.Action) string {
	switch action {
	case rules.Deny, rules.Reject:
		return "block"
	default:
		return "allow"
	}
}

func windowsProtocol(protocol rules.Protocol) string {
	switch protocol {
	case rules.ProtocolTCP, rules.ProtocolUDP:
		return string(protocol)
	case rules.ProtocolICMP:
		return "icmpv4"
	default:
		return "any"
	}
}

func windowsRuleName(rule rules.Rule) string {
	action := windowsAction(rule.Action)
	if rule.SourceIP != "" {
		return fmt.Sprintf("%s-source-%s-%d", action, rule.SourceIP, rule.Port)
	}
	if rule.DestIP != "" {
		return fmt.Sprintf("%s-dest-%s-%d", action, rule.DestIP, rule.Port)
	}
	return fmt.Sprintf("%s-%d-%s", action, rule.Port, windowsProtocol(rule.Protocol))
}
