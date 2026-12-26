// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
package drivers

import (
	"context"
	"errors"
	"strings"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

type Driver interface {
	Name() string      // all drivers
	IsAvailable() bool // all drivers

	// Apply is the VPN path: all drivers implement it; Windows returns ErrUnsupported,
	// pf consumes only DefaultDevice and Sets.
	Apply(ctx context.Context, plan rules.Plan) error
	// Stop removes the VPN policy: iptables/nftables/pf/firewalld; UFW delegates; Windows unsupported.
	Stop(ctx context.Context) error
	// Status reports the VPN policy: all drivers (Windows uses netsh).
	Status(ctx context.Context) (bool, error)

	// Enable/Disable are driver-wide switches, not the VPN policy:
	// iptables (INPUT policy), nftables (no-op/Stop), pf (pfctl), firewalld
	// (Enable only), Windows (netsh); UFW delegates.
	Enable() error
	Disable() error

	// SetDefaultPolicy: iptables/Windows only; UFW delegates; others unsupported.
	SetDefaultPolicy(direction rules.Direction, action rules.Action) error

	// Port/source/forward helpers: iptables/nftables/firewalld/Windows;
	// UFW delegates; pf unsupported.
	AllowPort(port int, protocol rules.Protocol, comment string) error
	DenyPort(port int, protocol rules.Protocol, comment string) error
	AllowSource(ip string, port int, protocol rules.Protocol, comment string) error
	DenySource(ip string, port int, protocol rules.Protocol, comment string) error
	AllowForward(source, dest string, port int, protocol rules.Protocol, comment string) error
	DenyForward(source, dest string, port int, protocol rules.Protocol, comment string) error
	AddRule(rule rules.Rule) error

	// RemoveRule: iptables/Windows only; UFW delegates; others unsupported.
	RemoveRule(rule rules.Rule) error
	// ListRules: iptables only; UFW delegates; others unsupported.
	ListRules() ([]rules.Rule, error)
	// Reset: iptables/nftables/pf/firewalld/Windows; UFW delegates.
	Reset() error
	// Close: all drivers; no driver-specific cleanup today.
	Close() error
}

var (
	ErrUnsupported = errors.New("firewall: operation not supported")
	ErrNoDriver    = errors.New("firewall: no supported driver found")
)

func planForRule(rule rules.Rule) rules.Plan {
	hook := "input"
	switch rule.Direction {
	case rules.Outbound:
		hook = "output"
	case rules.Forward:
		hook = "forward"
	}

	table := rule.Table
	if table == rules.NAT {
		hook = "output"
	} else if table == rules.NATPostrouting {
		hook = "postrouting"
	}

	chain := "gofirewall"
	rule.Chain = chain
	rule.Enabled = true

	return rules.Plan{
		Chains: []rules.Chain{
			{Family: rule.Family, Table: table, Name: hook, Hook: hook, Type: chainType(table), Priority: chainPriority(table)},
			{Family: rule.Family, Table: table, Name: chain},
		},
		Jumps: []rules.Jump{{Family: rule.Family, Table: table, From: hook, To: chain}},
		Rules: []rules.Rule{rule},
	}
}

func applyRule(d Driver, rule rules.Rule) error {
	return d.Apply(context.Background(), planForRule(rule))
}

func chainType(table rules.Table) string {
	if table == rules.NAT || table == rules.NATPostrouting {
		return "nat"
	}
	return "filter"
}

func chainPriority(table rules.Table) int {
	switch table {
	case rules.NAT:
		return -100
	case rules.NATPostrouting:
		return 100
	default:
		return 0
	}
}

func setElements(sets []rules.Set, name string) []string {
	for _, set := range sets {
		if set.Name == name {
			return set.Elements
		}
	}
	return nil
}

func families(family rules.Family) []rules.Family {
	if family == rules.FamilyAny {
		return []rules.Family{rules.IPv4, rules.IPv6}
	}
	return []rules.Family{family}
}

func builtinChain(direction rules.Direction) string {
	switch direction {
	case rules.Outbound:
		return "OUTPUT"
	case rules.Forward:
		return "FORWARD"
	default:
		return "INPUT"
	}
}

func builtinChainName(name string) string {
	switch strings.ToLower(name) {
	case "input":
		return "INPUT"
	case "output":
		return "OUTPUT"
	case "forward":
		return "FORWARD"
	case "prerouting":
		return "PREROUTING"
	case "postrouting":
		return "POSTROUTING"
	default:
		return name
	}
}
