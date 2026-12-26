//go:build windows

package firewall

import "0xacab.org/leap/tunnel-manager/pkg/firewall/rules"

// buildPlan is never applied on Windows: windowsDriver.Apply returns ErrUnsupported.
func buildPlan(config) (rules.Plan, error) {
	return rules.Plan{}, errUnsupportedPlatform
}
