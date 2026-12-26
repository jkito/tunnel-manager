package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
	"0xacab.org/leap/tunnel-manager/pkg/helper"
	"0xacab.org/leap/tunnel-manager/pkg/openvpn"
)

var Version = "dev"

var (
	gatewayIP   string
	gatewayPort int
	protocol    string
	certPath    string
	bridgeAddr  string
	bridgeAuth  string
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:          "tunnel-manager",
	Short:        "Turn-key VPN tunnel management for the LEAP platform",
	Version:      Version,
	SilenceUsage: true,
}

// connect stays in the foreground for as long as the tunnel is up: it
// owns the openvpn management interface, streams its output, and
// disconnects gracefully when interrupted.
var connectCmd = &cobra.Command{
	Use:   "connect",
	Short: "Connect to the VPN",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := netip.ParseAddr(gatewayIP); err != nil {
			return fmt.Errorf("tunnel-manager: invalid gateway-ip %q", gatewayIP)
		}
		if gatewayPort <= 0 || gatewayPort > 65535 {
			return fmt.Errorf("tunnel-manager: invalid gateway-port %d", gatewayPort)
		}
		protocol = strings.ToLower(protocol)
		if protocol != "udp" && protocol != "tcp" {
			return fmt.Errorf("tunnel-manager: invalid protocol %q", protocol)
		}
		if bridgeAddr != "" {
			return fmt.Errorf("tunnel-manager: bridge support is not implemented yet")
		}
		cert, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		config, err := openvpn.BuildConfig(openvpn.Gateway{
			IP:       netip.MustParseAddr(gatewayIP),
			Port:     gatewayPort,
			Protocol: protocol,
		}, cert)
		if err != nil {
			return err
		}

		helperClient := helper.NewClient()
		vpn, err := openvpn.New()
		if err != nil {
			return err
		}
		defer func() {
			_ = vpn.Disconnect()
			_ = helperClient.Stop(context.Background())
		}()

		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		nameserver := firewall.NameserverTCP
		if protocol == "udp" {
			nameserver = firewall.NameserverUDP
		}
		connectErr := make(chan error, 1)
		go func() {
			// the firewall goes up first: if openvpn then fails,
			// nothing has leaked outside the tunnel
			if err := helperClient.Start(ctx, helper.StartRequest{
				Gateways:   []string{gatewayIP},
				Nameserver: nameserver,
			}); err != nil {
				connectErr <- err
				return
			}
			vpn.SetConfig(config)
			if err := vpn.Connect(ctx); err != nil {
				_ = helperClient.Stop(context.Background())
				connectErr <- err
				return
			}
			connectErr <- nil
		}()

		logs := vpn.LogsChan()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		var lastStatus openvpn.Status
		for {
			select {
			case line, ok := <-logs:
				if !ok {
					return nil
				}
				fmt.Println(line)
			case err := <-connectErr:
				if err != nil {
					return err
				}
				connectErr = nil
			case <-ticker.C:
				if s := vpn.Status(); s != lastStatus {
					lastStatus = s
					fmt.Println("status: " + string(s))
				}
			case <-ctx.Done():
				return nil
			}
		}
	},
}

var disconnectCmd = &cobra.Command{
	Use:   "disconnect",
	Short: "Disconnect from the VPN",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		client := helper.NewClient()
		if pidRunning() {
			if err := client.OpenVPNStop(cmd.Context()); err != nil {
				return err
			}
		}
		return client.Stop(cmd.Context())
	},
}

// status is a best effort check from outside the connect process: the
// rich state lives in its management connection.
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Report the tunnel status",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		up, err := helper.NewClient().Status(cmd.Context())
		if err != nil {
			return err
		}
		if up && pidRunning() {
			fmt.Println("connected")
		} else {
			fmt.Println("disconnected")
		}
		return nil
	},
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version",
	Args:  cobra.NoArgs,
	Run:   func(cmd *cobra.Command, args []string) { fmt.Println(Version) },
}

func init() {
	rootCmd.SetHelpCommand(&cobra.Command{Use: "no-help", Hidden: true})
	rootCmd.CompletionOptions.DisableDefaultCmd = true

	connectCmd.Flags().StringVar(&gatewayIP, "gateway-ip", "", "gateway IPv4 address")
	connectCmd.Flags().IntVar(&gatewayPort, "gateway-port", 0, "gateway port")
	connectCmd.Flags().StringVar(&protocol, "protocol", "udp", "gateway transport protocol")
	connectCmd.Flags().StringVar(&certPath, "cert", "", "path to the openvpn cert blob")
	connectCmd.Flags().StringVar(&bridgeAddr, "bridge", "", "obfs4 bridge address")
	connectCmd.Flags().StringVar(&bridgeAuth, "bridge-auth", "none", "bridge authentication method")
	_ = connectCmd.MarkFlagRequired("gateway-ip")
	_ = connectCmd.MarkFlagRequired("gateway-port")
	_ = connectCmd.MarkFlagRequired("cert")

	rootCmd.AddCommand(connectCmd, disconnectCmd, statusCmd, versionCmd)
}

// pidRunning reports whether the supervised openvpn from a connect
// process is still alive.
func pidRunning() bool {
	data, err := os.ReadFile(openvpn.PidfilePath())
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid))); err != nil {
		return false
	}
	return true
}
