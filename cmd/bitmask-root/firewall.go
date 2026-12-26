package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/spf13/cobra"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
)

var (
	nameserver string
	restart    bool
)

var errFirewallDown = errors.New("firewall is down")

var firewallCmd = &cobra.Command{
	Use:   "firewall",
	Short: "Manage the VPN firewall",
}

var firewallStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the VPN firewall",
	Args:  cobra.MinimumNArgs(1),
	RunE:  runFirewallStart,
}

var firewallStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the VPN firewall",
	Args:  cobra.NoArgs,
	RunE:  runFirewallStop,
}

var firewallIsupCmd = &cobra.Command{
	Use:   "isup",
	Short: "Report whether the VPN firewall is up",
	Args:  cobra.NoArgs,
	RunE:  runFirewallIsup,
}

func init() {
	firewallStartCmd.Flags().StringVar(&nameserver, "nameserver", defaultNameserver(), "VPN DNS server")
	firewallStartCmd.Flags().StringVar(&driverName, "driver", "", "firewall driver")
	firewallStartCmd.Flags().BoolVar(&restart, "restart", false, "keep the firewall up if the policy fails to apply")

	firewallStopCmd.Flags().StringVar(&driverName, "driver", "", "firewall driver")
	firewallIsupCmd.Flags().StringVar(&driverName, "driver", "", "firewall driver")

	firewallCmd.AddCommand(firewallStartCmd, firewallStopCmd, firewallIsupCmd)
	rootCmd.AddCommand(firewallCmd)
}

func runFirewallStart(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}

	gateways := make([]netip.Addr, 0, len(args))
	for _, value := range args {
		gateway, err := netip.ParseAddr(value)
		if err != nil || !gateway.Is4() {
			return fmt.Errorf("bitmask-root: invalid gateway %q", value)
		}
		gateways = append(gateways, gateway)
	}

	nameserverAddr, err := netip.ParseAddr(nameserver)
	if err != nil || !nameserverAddr.Is4() {
		return fmt.Errorf("bitmask-root: invalid nameserver %q", nameserver)
	}

	manager, err := newManager(driverName)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	return manager.Start(ctx, firewall.Options{
		Gateways:   gateways,
		Nameserver: nameserverAddr,
		Debug:      os.Getenv("DEBUG") != "",
		Restart:    restart,
	})
}

func runFirewallStop(cmd *cobra.Command, _ []string) error {
	if err := requireRoot(); err != nil {
		return err
	}

	manager, err := newManager(driverName)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	return manager.Stop(ctx)
}

func runFirewallIsup(cmd *cobra.Command, _ []string) error {
	if err := requireRoot(); err != nil {
		return err
	}

	manager, err := newManager(driverName)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	up, err := manager.Status(ctx)
	if err != nil {
		return err
	}
	if !up {
		fmt.Println("down")
		return errFirewallDown
	}
	fmt.Println("up")
	return nil
}
