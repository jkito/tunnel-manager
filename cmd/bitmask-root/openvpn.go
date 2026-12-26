package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"0xacab.org/leap/tunnel-manager/pkg/openvpn"
)

var (
	openvpnConfig  string
	openvpnPidfile string
)

var openvpnCmd = &cobra.Command{
	Use:   "openvpn",
	Short: "Manage the OpenVPN process",
}

// start runs openvpn with a config file and a restricted set of
// arguments, on behalf of the unprivileged client that owns the
// management interface.
var openvpnStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start OpenVPN in the foreground",
	RunE:  runOpenVPNStart,
}

var openvpnStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop a running OpenVPN process",
	Args:  cobra.NoArgs,
	RunE:  runOpenVPNStop,
}

// allowedOpenVPNFlags are the only openvpn arguments an unprivileged
// caller may pass through, with their argument counts.
var allowedOpenVPNFlags = map[string]int{
	"--management":        3, // address, unix|port, password file
	"--management-client": 0,
	"--auth-user-pass":    1,
	"--auth-nocache":      0,
	"--verb":              1,
}

func init() {
	openvpnStartCmd.Flags().StringVar(&openvpnConfig, "config", "", "path to the OpenVPN config file")
	openvpnStartCmd.Flags().StringVar(&openvpnPidfile, "pidfile", openvpn.PidfilePath(), "file the OpenVPN pid is written to")
	_ = openvpnStartCmd.MarkFlagRequired("config")

	openvpnStopCmd.Flags().StringVar(&openvpnPidfile, "pidfile", openvpn.PidfilePath(), "file the OpenVPN pid is read from")

	openvpnCmd.AddCommand(openvpnStartCmd, openvpnStopCmd)
	rootCmd.AddCommand(openvpnCmd)
}

func runOpenVPNStart(cmd *cobra.Command, args []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(openvpnConfig); err != nil {
		return fmt.Errorf("bitmask-root: reading config: %w", err)
	}
	extra, err := validateOpenVPNArgs(args)
	if err != nil {
		return err
	}

	binary, err := exec.LookPath("openvpn")
	if err != nil {
		return errors.New("bitmask-root: openvpn binary not found in PATH")
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	proc := exec.CommandContext(ctx, binary, append([]string{"--config", openvpnConfig}, extra...)...)
	proc.Cancel = func() error { return proc.Process.Signal(syscall.SIGTERM) }
	proc.WaitDelay = 10 * time.Second
	proc.Stdout = os.Stdout
	proc.Stderr = os.Stderr
	if err := proc.Start(); err != nil {
		return err
	}

	if err := os.WriteFile(openvpnPidfile, []byte(strconv.Itoa(proc.Process.Pid)), 0o644); err != nil {
		return err
	}
	defer func() { _ = os.Remove(openvpnPidfile) }()
	return proc.Wait()
}

func validateOpenVPNArgs(args []string) ([]string, error) {
	var out []string
	for i := 0; i < len(args); {
		want, ok := allowedOpenVPNFlags[args[i]]
		if !ok {
			return nil, fmt.Errorf("bitmask-root: openvpn argument %q is not allowed", args[i])
		}
		if len(args)-i-1 < want {
			return nil, fmt.Errorf("bitmask-root: openvpn argument %q is missing values", args[i])
		}
		out = append(out, args[i:i+1+want]...)
		i += 1 + want
	}
	return out, nil
}

func runOpenVPNStop(_ *cobra.Command, _ []string) error {
	data, err := os.ReadFile(openvpnPidfile)
	if err != nil {
		return fmt.Errorf("bitmask-root: reading pidfile: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("bitmask-root: invalid pidfile content %q", data)
	}
	if err := stopProcess(pid); err != nil {
		return err
	}
	if err := os.Remove(openvpnPidfile); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// openvpnSession adapts a supervised openvpn process to the helper
// REST API. Start blocks until the tunnel is connected or fails.
type openvpnSession struct {
	mu     sync.Mutex
	client *openvpn.Client
	active bool
}

func newOpenVPNSession() *openvpnSession { return &openvpnSession{} }

func (s *openvpnSession) Start(ctx context.Context, config []byte, username, password string) error {
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return openvpn.ErrAlreadyRunning
	}
	s.active = true
	old := s.client
	s.client = nil
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}()

	if old != nil {
		old.Disconnect()
	}
	client, err := openvpn.New()
	if err != nil {
		return err
	}
	client.SetConfig(config)
	if username != "" {
		client.SetCredentials(username, password)
	}

	s.mu.Lock()
	s.client = client
	s.mu.Unlock()

	if err := client.Connect(ctx); err != nil {
		return fmt.Errorf("%w\n%s", err, logTail(client))
	}
	return nil
}

func (s *openvpnSession) Stop(ctx context.Context) error {
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return nil
	}
	return client.DisconnectAndWait(ctx)
}

func (s *openvpnSession) Status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return string(openvpn.StatusDisconnected)
	}
	return string(s.client.Status())
}

// logTail collects the openvpn output buffered while a start attempt
// failed, so the caller sees why.
func logTail(c *openvpn.Client) string {
	time.Sleep(300 * time.Millisecond)
	var lines []string
	for {
		select {
		case line, ok := <-c.LogsChan():
			if !ok {
				return strings.Join(lines, "\n")
			}
			lines = append(lines, line)
			if len(lines) > 30 {
				lines = lines[1:]
			}
		default:
			return strings.Join(lines, "\n")
		}
	}
}
