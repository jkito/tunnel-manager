// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// baseDriver supplies ErrUnsupported defaults for optional driver methods.
package drivers

import (
	"context"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

type baseDriver struct{}

func (baseDriver) Apply(context.Context, rules.Plan) error               { return ErrUnsupported }
func (baseDriver) Stop(context.Context) error                            { return ErrUnsupported }
func (baseDriver) Status(context.Context) (bool, error)                  { return false, ErrUnsupported }
func (baseDriver) Enable() error                                         { return ErrUnsupported }
func (baseDriver) Disable() error                                        { return ErrUnsupported }
func (baseDriver) SetDefaultPolicy(rules.Direction, rules.Action) error  { return ErrUnsupported }
func (baseDriver) AllowPort(int, rules.Protocol, string) error           { return ErrUnsupported }
func (baseDriver) DenyPort(int, rules.Protocol, string) error            { return ErrUnsupported }
func (baseDriver) AllowSource(string, int, rules.Protocol, string) error { return ErrUnsupported }
func (baseDriver) DenySource(string, int, rules.Protocol, string) error  { return ErrUnsupported }
func (baseDriver) AllowForward(string, string, int, rules.Protocol, string) error {
	return ErrUnsupported
}
func (baseDriver) DenyForward(string, string, int, rules.Protocol, string) error {
	return ErrUnsupported
}
func (baseDriver) AddRule(rules.Rule) error         { return ErrUnsupported }
func (baseDriver) RemoveRule(rules.Rule) error      { return ErrUnsupported }
func (baseDriver) ListRules() ([]rules.Rule, error) { return nil, ErrUnsupported }
func (baseDriver) Reset() error                     { return ErrUnsupported }
func (baseDriver) Close() error                     { return nil }
