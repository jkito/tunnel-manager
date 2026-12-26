//go:build darwin

package firewall

import "0xacab.org/leap/tunnel-manager/pkg/firewall/rules"

// buildPlan builds the pf plan. pf consumes only DefaultDevice and the
// bitmask_gateways set; Chains, Jumps and Rules are intentionally empty.
func buildPlan(cfg config) (rules.Plan, error) {
	elements := gatewayStrings(cfg.Gateways)
	// pf allows DNS only to table members, so the nameserver joins the gateway table.
	elements = append(elements, cfg.Nameserver.String())

	return rules.Plan{
		DefaultDevice: cfg.DefaultDevice,
		Sets: []rules.Set{
			{Family: rules.IPv4, Name: "bitmask_gateways", Elements: elements},
		},
	}, nil
}
