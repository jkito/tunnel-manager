//go:build linux

package firewall

import "0xacab.org/leap/tunnel-manager/pkg/firewall/rules"

// buildPlan builds the shared Linux plan consumed by iptables, nftables and
// firewalld; UFW delegates to iptables.
func buildPlan(cfg config) (rules.Plan, error) {
	device := cfg.DefaultDevice
	plan := rules.Plan{
		// pf is the only driver that reads DefaultDevice; Linux drivers use Rule.OutInterface.
		DefaultDevice: device,
		Chains: []rules.Chain{
			{Family: rules.FamilyAny, Table: rules.Filter, Name: "output", Hook: "output", Type: "filter", Priority: 0},
			{Family: rules.FamilyAny, Table: rules.Filter, Name: "bitmask"},
			{Family: rules.IPv4, Table: rules.NAT, Name: "output", Hook: "output", Type: "nat", Priority: -100},
			{Family: rules.IPv4, Table: rules.NAT, Name: "bitmask"},
			{Family: rules.IPv4, Table: rules.NATPostrouting, Name: "postrouting", Hook: "postrouting", Type: "nat", Priority: 100},
			{Family: rules.IPv4, Table: rules.NATPostrouting, Name: "bitmask_postrouting"},
		},
		Jumps: []rules.Jump{
			{Family: rules.FamilyAny, Table: rules.Filter, From: "output", To: "bitmask"},
			{Family: rules.IPv4, Table: rules.NAT, From: "output", To: "bitmask"},
			{Family: rules.IPv4, Table: rules.NATPostrouting, From: "postrouting", To: "bitmask_postrouting"},
		},
		// iptables/firewalld expand DestSet; nftables renders these as named sets.
		Sets: []rules.Set{
			{Family: rules.IPv4, Name: "bitmask_gateways", Elements: gatewayStrings(cfg.Gateways)},
			{Family: rules.IPv4, Name: "bitmask_local_dns", Elements: []string{"127.0.1.1", "127.0.0.1", "127.0.0.53"}},
		},
	}

	add := func(rule rules.Rule) {
		rule.Enabled = true
		plan.Rules = append(plan.Rules, rule)
	}

	add(rules.Rule{Family: rules.IPv4, Table: rules.NAT, Chain: "bitmask", Action: rules.Return, DestSet: "bitmask_gateways"})
	add(rules.Rule{Family: rules.IPv4, Table: rules.NAT, Chain: "bitmask", Action: rules.Allow, Protocol: rules.ProtocolUDP, DestSet: "bitmask_local_dns", DestPort: 53})
	for _, protocol := range []rules.Protocol{rules.ProtocolUDP, rules.ProtocolTCP} {
		add(rules.Rule{
			Family:    rules.IPv4,
			Table:     rules.NAT,
			Chain:     "bitmask",
			Action:    rules.DNAT,
			Protocol:  protocol,
			DestPort:  53,
			ToAddress: cfg.Nameserver.String() + ":53",
		})
	}
	for _, protocol := range []rules.Protocol{rules.ProtocolUDP, rules.ProtocolTCP} {
		add(rules.Rule{
			Family:   rules.IPv4,
			Table:    rules.NATPostrouting,
			Chain:    "bitmask_postrouting",
			Action:   rules.Masquerade,
			Protocol: protocol,
			DestIP:   cfg.Nameserver.String(),
			DestPort: 53,
		})
	}

	if len(cfg.AllowIPv4) == 0 && cfg.LocalIPv4.IsValid() {
		add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Allow, DestIP: cfg.LocalIPv4.String(), OutInterface: device})
	}
	if cfg.LocalIPv4.IsValid() {
		for _, protocol := range []rules.Protocol{rules.ProtocolUDP, rules.ProtocolTCP} {
			add(rules.Rule{
				Family:       rules.IPv4,
				Table:        rules.Filter,
				Chain:        "bitmask",
				Action:       rules.Allow,
				SourceIP:     cfg.LocalIPv4.String(),
				OutInterface: device,
				Protocol:     protocol,
				DestPort:     53,
			})
		}
		add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Return, Protocol: rules.ProtocolUDP, DestIP: "239.255.255.250", DestPort: 1900, OutInterface: device})
		add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Return, Protocol: rules.ProtocolUDP, DestIP: "224.0.0.251", DestPort: 5353, OutInterface: device})
	}

	if len(cfg.AllowIPv6) == 0 && cfg.LocalIPv6.IsValid() {
		add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Allow, DestIP: cfg.LocalIPv6.String(), OutInterface: device})
	}
	if cfg.LocalIPv6.IsValid() {
		add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Return, Protocol: rules.ProtocolUDP, DestIP: "ff05::c", DestPort: 1900, OutInterface: device})
		add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Return, Protocol: rules.ProtocolUDP, DestIP: "ff02::fb", DestPort: 5353, OutInterface: device})
	}

	add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Allow, DestSet: "bitmask_gateways", OutInterface: device})

	if cfg.Debug {
		add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Log, OutInterface: device, Comment: "iptables denied: "})
		add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Log, OutInterface: device, Comment: "iptables denied: "})
	}

	if len(cfg.AllowIPv4) > 0 {
		for _, address := range cfg.AllowIPv4 {
			add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Allow, DestIP: address.String(), OutInterface: device})
		}
		if cfg.LocalIPv4.IsValid() {
			add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Reject, DestIP: cfg.LocalIPv4.String(), OutInterface: device})
		}
	}

	if len(cfg.AllowIPv6) > 0 {
		for _, address := range cfg.AllowIPv6 {
			add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Allow, DestIP: address.String(), OutInterface: device})
		}
		if cfg.LocalIPv6.IsValid() {
			add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Reject, DestIP: cfg.LocalIPv6.String(), OutInterface: device})
		}
	}

	add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Reject, Protocol: rules.ProtocolTCP})
	add(rules.Rule{Family: rules.IPv6, Table: rules.Filter, Chain: "bitmask", Action: rules.Reject, Protocol: rules.ProtocolUDP})
	add(rules.Rule{Family: rules.IPv4, Table: rules.Filter, Chain: "bitmask", Action: rules.Reject, OutInterface: device})

	return plan, nil
}
