package firewall

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
)

const (
	NameserverTCP = "10.41.0.1"
	NameserverUDP = "10.42.0.1"

	defaultIPv4AllowFile = "/etc/bitmask/ipv4.allow"
	defaultIPv6AllowFile = "/etc/bitmask/ipv6.allow"
)

// Options is what the caller asks for.
type Options struct {
	Gateways      []netip.Addr // Linux set/rules and macOS pf table
	Nameserver    netip.Addr   // Linux DNAT/MASQUERADE and macOS pf table
	DefaultDevice string       // optional; Linux OutInterface / macOS pf default_device
	LocalIPv4     netip.Prefix // optional override; Linux only
	LocalIPv6     netip.Prefix // optional override; Linux only
	AllowIPv4File string       // Linux only; defaults to /etc/bitmask/ipv4.allow
	AllowIPv6File string       // Linux only; defaults to /etc/bitmask/ipv6.allow
	Debug         bool         // Linux only; adds LOG rules
	Restart       bool         // keep the firewall up if Apply fails
}

// config is the resolved firewall configuration for this host.
type config struct {
	DefaultDevice string       // Linux OutInterface / macOS pf default_device
	LocalIPv4     netip.Prefix // Linux only
	LocalIPv6     netip.Prefix // Linux only
	Gateways      []netip.Addr // Linux set/rules and macOS pf table
	Nameserver    netip.Addr   // Linux NAT and macOS pf table
	AllowIPv4     []netip.Addr // Linux only
	AllowIPv6     []netip.Addr // Linux only
	Debug         bool         // Linux only
}

func DefaultNameserver() netip.Addr {
	return netip.MustParseAddr(NameserverTCP)
}

func normalize(opts Options) (Options, error) {
	if !opts.Nameserver.IsValid() {
		opts.Nameserver = DefaultNameserver()
	}
	if !opts.Nameserver.Is4() {
		return opts, fmt.Errorf("firewall: nameserver must be IPv4")
	}
	if len(opts.Gateways) == 0 {
		return opts, errors.New("firewall: at least one gateway is required")
	}
	for _, gateway := range opts.Gateways {
		if !gateway.Is4() {
			return opts, fmt.Errorf("firewall: gateway %s is not IPv4", gateway)
		}
	}
	if opts.AllowIPv4File == "" {
		opts.AllowIPv4File = defaultIPv4AllowFile
	}
	if opts.AllowIPv6File == "" {
		opts.AllowIPv6File = defaultIPv6AllowFile
	}
	return opts, nil
}

func readAllowFile(path string) ([]netip.Addr, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var addresses []netip.Addr
	for _, line := range strings.Split(string(data), "\n") {
		address, err := netip.ParseAddr(strings.TrimSpace(line))
		if err != nil || !address.IsPrivate() {
			continue
		}
		addresses = append(addresses, address)
	}
	return addresses, nil
}

func gatewayStrings(gateways []netip.Addr) []string {
	result := make([]string, 0, len(gateways))
	for _, gateway := range gateways {
		result = append(result, gateway.String())
	}
	return result
}

func splitAllowAddresses(addresses []netip.Addr) (ipv4, ipv6 []netip.Addr) {
	for _, address := range addresses {
		if address.Is4() {
			ipv4 = append(ipv4, address)
		} else {
			ipv6 = append(ipv6, address)
		}
	}
	return ipv4, ipv6
}
