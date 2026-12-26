package firewall

import "0xacab.org/leap/tunnel-manager/pkg/firewall/drivers"

type Command = drivers.Command
type Runner = drivers.Runner
type ExecRunner = drivers.ExecRunner

func ExitCode(err error) int {
	return drivers.ExitCode(err)
}
