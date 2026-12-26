package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
	"0xacab.org/leap/tunnel-manager/pkg/firewall/drivers"
	"0xacab.org/leap/tunnel-manager/pkg/helper"
)

var Version = "dev"

var (
	driverName string

	socketPath string
	socketUID  uint
	socketGID  int
	debug      bool
)

func main() {
	if runUnderSCM() {
		if err := runService(); err != nil {
			os.Exit(1)
		}
		return
	}
	err := rootCmd.Execute()
	if err != nil && !errors.Is(err, errFirewallDown) {
		fmt.Fprintln(os.Stderr, err)
	}
	if err != nil {
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:           "bitmask-root",
	Short:         "Privileged helper for the LEAP VPN firewall",
	Version:       Version,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Serve the helper REST API over a unix socket",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireRoot(); err != nil {
			return err
		}

		manager, err := newManager(driverName)
		if err != nil {
			return err
		}

		server := helper.NewServer(manager, newOpenVPNSession(), helper.ServerConfig{
			SocketPath: socketPath,
			SocketUID:  uint32(socketUID),
			SocketGID:  socketGID,
			Debug:      debug,
			Version:    Version,
		})
		return server.Serve(cmd.Context())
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

	serveCmd.Flags().StringVar(&socketPath, "socket", helper.DefaultSocketPath, "unix socket path")
	serveCmd.Flags().UintVar(&socketUID, "socket-uid", uint(os.Getuid()), "allowed socket uid")
	serveCmd.Flags().IntVar(&socketGID, "socket-gid", os.Getgid(), "socket group id")
	serveCmd.Flags().StringVar(&driverName, "driver", "", "firewall driver")
	serveCmd.Flags().BoolVar(&debug, "debug", false, "log denied packets")

	rootCmd.AddCommand(serveCmd, versionCmd)
}

func newManager(driverName string) (*firewall.Manager, error) {
	runner := firewall.ExecRunner{}
	if driverName == "" {
		return firewall.NewWithRunner(runner)
	}
	driver, err := drivers.DriverByName(runner, driverName)
	if err != nil {
		return nil, err
	}
	return firewall.NewWithDriver(driver, runner), nil
}

func defaultNameserver() string {
	if os.Getenv("UDP") == "1" {
		return firewall.NameserverUDP
	}
	return firewall.NameserverTCP
}
