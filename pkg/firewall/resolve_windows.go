//go:build windows

package firewall

import "context"

func resolve(context.Context, Options, Runner) (config, error) {
	return config{}, errUnsupportedPlatform
}
