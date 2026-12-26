//go:build darwin

package firewall

import (
	"context"
	"errors"
	"strings"
)

func resolve(ctx context.Context, opts Options, runner Runner) (config, error) {
	opts, err := normalize(opts)
	if err != nil {
		return config{}, err
	}

	device := opts.DefaultDevice
	if device == "" {
		out, err := runner.Output(ctx, Command{Name: "route", Args: []string{"-n", "get", "-net", "default"}})
		if err != nil {
			return config{}, err
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "interface:" {
				device = fields[1]
				break
			}
		}
		if device == "" {
			return config{}, errors.New("firewall: default device not found")
		}
	}

	return config{
		DefaultDevice: device,
		Gateways:      opts.Gateways,
		Nameserver:    opts.Nameserver,
		Debug:         opts.Debug,
	}, nil
}
