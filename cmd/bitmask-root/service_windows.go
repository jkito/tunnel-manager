//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"0xacab.org/leap/tunnel-manager/pkg/helper"
)

const serviceName = "tunnel-manager-helper"

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage the helper Windows service",
}

var serviceInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the helper as a Windows service",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireRoot(); err != nil {
			return err
		}
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		if s, err := m.OpenService(serviceName); err == nil {
			s.Close()
			return fmt.Errorf("bitmask-root: service %q already exists", serviceName)
		}
		s, err := m.CreateService(serviceName, exePath, mgr.Config{
			DisplayName: "LEAP Tunnel Manager Helper",
			Description: "Privileged helper for the LEAP VPN tunnel manager",
			StartType:   mgr.StartAutomatic,
		})
		if err != nil {
			return err
		}
		defer s.Close()
		return nil
	},
}

var serviceStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the helper service",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireRoot(); err != nil {
			return err
		}
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		if err := s.Start(); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
			return err
		}
		return nil
	},
}

var serviceStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the helper service",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireRoot(); err != nil {
			return err
		}
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		status, err := s.Control(svc.Stop)
		if err != nil {
			return err
		}
		deadline := time.Now().Add(30 * time.Second)
		for status.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("bitmask-root: service did not stop in time")
			}
			time.Sleep(300 * time.Millisecond)
			status, err = s.Query()
			if err != nil {
				return err
			}
		}
		return nil
	},
}

var serviceRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove the helper service",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireRoot(); err != nil {
			return err
		}
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		return s.Delete()
	},
}

func init() {
	serviceCmd.AddCommand(serviceInstallCmd, serviceStartCmd, serviceStopCmd, serviceRemoveCmd)
	rootCmd.AddCommand(serviceCmd)
}

// runUnderSCM reports whether the service control manager started us.
func runUnderSCM() bool {
	inService, err := svc.IsWindowsService()
	return err == nil && inService
}

// runService runs the helper server for the SCM; the service is
// installed without arguments, so it always uses the default socket.
func runService() error {
	return svc.Run(serviceName, &helperService{})
}

type helperService struct{}

func (s *helperService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	manager, err := newManager("")
	if err != nil {
		status <- svc.Status{State: svc.Stopped}
		return true, 1
	}
	server := helper.NewServer(manager, newOpenVPNSession(), helper.ServerConfig{
		SocketPath: helper.DefaultSocketPath,
		Version:    Version,
	})

	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		case err := <-done:
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
