//go:build linux

package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

func resolve(ctx context.Context, opts Options, runner Runner) (config, error) {
	opts, err := normalize(opts)
	if err != nil {
		return config{}, err
	}

	device := opts.DefaultDevice
	if device == "" {
		device, err = defaultDevice(ctx, runner)
		if err != nil {
			return config{}, err
		}
	}

	local4, local6 := opts.LocalIPv4, opts.LocalIPv6
	if !local4.IsValid() || !local6.IsValid() {
		detected4, detected6, err := localAddresses(ctx, runner, device)
		if err != nil {
			return config{}, err
		}
		if !local4.IsValid() {
			local4 = detected4
		}
		if !local6.IsValid() {
			local6 = detected6
		}
	}

	ipv4File, err := readAllowFile(opts.AllowIPv4File)
	if err != nil {
		return config{}, err
	}
	ipv6File, err := readAllowFile(opts.AllowIPv6File)
	if err != nil {
		return config{}, err
	}
	allow4, _ := splitAllowAddresses(ipv4File)
	_, allow6 := splitAllowAddresses(ipv6File)

	return config{
		DefaultDevice: device,
		LocalIPv4:     local4,
		LocalIPv6:     local6,
		Gateways:      opts.Gateways,
		Nameserver:    opts.Nameserver,
		AllowIPv4:     allow4,
		AllowIPv6:     allow6,
		Debug:         opts.Debug,
	}, nil
}

func defaultDevice(ctx context.Context, runner Runner) (string, error) {
	out, err := runner.Output(ctx, Command{Name: "ip", Args: []string{"route", "show"}})
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		for i, field := range fields {
			if field == "dev" && i+1 < len(fields) {
				return fields[i+1], nil
			}
		}
	}
	return "", errors.New("firewall: default device not found")
}

func localAddresses(ctx context.Context, runner Runner, device string) (netip.Prefix, netip.Prefix, error) {
	out, err := runner.Output(ctx, Command{Name: "ip", Args: []string{"-o", "address", "show", "dev", device}})
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, err
	}

	var local4, local6 netip.Prefix
	fields := strings.Fields(string(out))
	for i, field := range fields {
		if i+1 >= len(fields) {
			break
		}
		switch field {
		case "inet":
			if !local4.IsValid() {
				if prefix, err := netip.ParsePrefix(fields[i+1]); err == nil {
					local4 = prefix
				}
			}
		case "inet6":
			if !local6.IsValid() {
				if prefix, err := netip.ParsePrefix(fields[i+1]); err == nil {
					local6 = prefix
				}
			}
		}
	}
	return local4, local6, nil
}

func enableForwarding(ctx context.Context, runner Runner) error {
	return runner.Run(ctx, Command{Name: "sysctl", Args: []string{"-w", "net.ipv4.ip_forward=1"}})
}
