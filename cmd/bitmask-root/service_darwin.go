//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"0xacab.org/leap/tunnel-manager/pkg/helper"
)

const (
	launchdLabel     = "se.leap.bitmask.helper"
	launchdPlistPath = "/Library/LaunchDaemons/se.leap.bitmask.helper.plist"
	helperLogPath    = "/var/log/se.leap.bitmask.helper.log"
)

var (
	serviceSocket    string
	serviceSocketUID int
	serviceSocketGID int
)

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage the helper launchd daemon",
}

var serviceInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the helper as a launchd daemon",
	Args:  cobra.NoArgs,
	RunE:  runServiceInstall,
}

var serviceStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the helper daemon",
	Args:  cobra.NoArgs,
	RunE:  runServiceStart,
}

var serviceStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the helper daemon",
	Args:  cobra.NoArgs,
	RunE:  runServiceStop,
}

var serviceRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove the helper daemon",
	Args:  cobra.NoArgs,
	RunE:  runServiceRemove,
}

func init() {
	serviceInstallCmd.Flags().StringVar(&serviceSocket, "socket", helper.DefaultSocketPath, "unix socket path")
	serviceInstallCmd.Flags().IntVar(&serviceSocketUID, "socket-uid", sudoID("SUDO_UID", os.Getuid()), "uid allowed on the helper socket")
	serviceInstallCmd.Flags().IntVar(&serviceSocketGID, "socket-gid", sudoID("SUDO_GID", os.Getgid()), "gid of the helper socket")

	serviceCmd.AddCommand(serviceInstallCmd, serviceStartCmd, serviceStopCmd, serviceRemoveCmd)
	rootCmd.AddCommand(serviceCmd)
}

// sudoID resolves the uid or gid the helper socket is opened for: the
// user running sudo, like the bitmask installer captured at install
// time.
func sudoID(env string, fallback int) int {
	if value := os.Getenv(env); value != "" {
		if id, err := strconv.Atoi(value); err == nil {
			return id
		}
	}
	return fallback
}

func runServiceInstall(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}

	// start from a clean state, like the bitmask installer
	_ = launchctl("bootout", "system/"+launchdLabel)

	// launchd runs daemons with a minimal PATH; the helper needs to
	// find openvpn, so the installing environment's PATH is baked in
	// (production bundles openvpn at a known location instead)
	daemonPath := os.Getenv("PATH")

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>serve</string>
    <string>--socket</string>
    <string>%s</string>
    <string>--socket-uid</string>
    <string>%d</string>
    <string>--socket-gid</string>
    <string>%d</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>%s</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, launchdLabel, exePath, serviceSocket, serviceSocketUID, serviceSocketGID,
		daemonPath, helperLogPath, helperLogPath)

	if err := os.WriteFile(launchdPlistPath, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("bitmask-root: writing %s: %w", launchdPlistPath, err)
	}
	// launchd rejects plists not owned by root:wheel
	if err := os.Chown(launchdPlistPath, 0, 0); err != nil {
		return err
	}
	return launchctl("bootstrap", "system", launchdPlistPath)
}

func runServiceStart(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if err := launchctl("print", "system/"+launchdLabel); err == nil {
		return launchctl("kickstart", "-k", "system/"+launchdLabel)
	}
	return launchctl("bootstrap", "system", launchdPlistPath)
}

func runServiceStop(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if err := launchctl("print", "system/"+launchdLabel); err != nil {
		return nil // not loaded
	}
	return launchctl("bootout", "system/"+launchdLabel)
}

func runServiceRemove(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	_ = launchctl("bootout", "system/"+launchdLabel)
	if err := os.Remove(launchdPlistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func launchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("bitmask-root: launchctl %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}
