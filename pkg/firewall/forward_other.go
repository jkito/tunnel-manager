//go:build !linux

package firewall

import "context"

func enableForwarding(context.Context, Runner) error {
	return nil
}
