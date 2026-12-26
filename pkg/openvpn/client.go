package openvpn

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const disconnectTimeout = 5 * time.Second

// Client starts an OpenVPN process, supervises it, and reports its
// state through the management interface.
type Client struct {
	config   []byte
	username string
	password string

	dir    string
	mgmt   *ManagementInterface
	proc   *process
	cancel context.CancelFunc
	done   chan struct{}

	running     bool
	processLock sync.Mutex

	dataMu        sync.Mutex
	logs          chan string
	status        chan Status
	errors        chan error
	currentStatus Status
	lastError     error
	closed        bool
}

func New() (*Client, error) {
	if err := checkBinary(); err != nil {
		return nil, err
	}
	return &Client{
		logs:          make(chan string, 100),
		status:        make(chan Status, 10),
		errors:        make(chan error, 2),
		currentStatus: StatusDisconnected,
	}, nil
}

func (c *Client) SetConfig(config []byte) { c.config = config }

func (c *Client) SetCredentials(username, password string) {
	c.username = username
	c.password = password
}

// Connect starts openvpn and blocks until the tunnel is connected,
// the process fails, or ctx is done.
func (c *Client) Connect(ctx context.Context) error {
	c.processLock.Lock()

	if c.running {
		c.processLock.Unlock()
		return ErrAlreadyRunning
	}
	if len(c.config) == 0 {
		c.processLock.Unlock()
		return ErrConfigMissing
	}

	c.dataMu.Lock()
	if c.closed {
		c.logs = make(chan string, 100)
		c.status = make(chan Status, 10)
		c.errors = make(chan error, 2)
		c.closed = false
	}
	c.lastError = nil
	c.dataMu.Unlock()

	if err := c.prepare(); err != nil {
		c.processLock.Unlock()
		return err
	}

	// the process outlives the caller's context: it must survive the
	// request that started it and only stop on Disconnect
	procCtx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.done = make(chan struct{})

	proc, err := startProcess(procCtx, c.processArgs())
	if err != nil {
		cancel()
		c.cleanup()
		c.processLock.Unlock()
		return err
	}

	c.proc = proc
	c.running = true
	c.sendStatus(StatusConnecting)

	go c.serveManagement()
	go c.monitor()

	c.processLock.Unlock()

	return c.waitForConnection(ctx)
}

// Disconnect stops openvpn: SIGTERM through the management interface,
// then a kill as fallback. It waits for the process to end.
func (c *Client) Disconnect() error {
	c.processLock.Lock()
	running := c.running
	c.running = false
	c.processLock.Unlock()

	if !running {
		return nil
	}

	_ = c.mgmt.SendSignal("SIGTERM")
	select {
	case <-c.done:
		return nil
	case <-time.After(disconnectTimeout):
	}
	if c.cancel != nil {
		c.cancel()
	}
	select {
	case <-c.done:
	case <-time.After(disconnectTimeout):
		_ = c.proc.Kill()
	}
	return nil
}

func (c *Client) DisconnectAndWait(ctx context.Context) error {
	if err := c.Disconnect(); err != nil {
		return err
	}
	for {
		select {
		case s, ok := <-c.status:
			if !ok {
				if c.Status() == StatusDisconnected || c.Status() == StatusError {
					return nil
				}
				return ErrDisconnectFailed
			}
			if s == StatusDisconnected || s == StatusError {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Client) Reconnect(ctx context.Context) error {
	if err := c.Disconnect(); err != nil {
		return err
	}
	time.Sleep(1 * time.Second)
	return c.Connect(ctx)
}

func (c *Client) Status() Status {
	c.dataMu.Lock()
	defer c.dataMu.Unlock()
	return c.currentStatus
}

func (c *Client) LogsChan() <-chan string   { return c.logs }
func (c *Client) StatusChan() <-chan Status { return c.status }
func (c *Client) ErrorsChan() <-chan error  { return c.errors }

// Pid returns the pid of the running openvpn process, 0 if none.
func (c *Client) Pid() int {
	if c.proc == nil {
		return 0
	}
	return c.proc.Pid()
}

func (c *Client) serveManagement() {
	// management failures kill the process, which the monitor reports
	_ = c.mgmt.serve(c.sendStatus)
}

func (c *Client) monitor() {
	err := c.proc.watch(c.sendLog)

	c.processLock.Lock()
	c.running = false
	c.processLock.Unlock()

	if err != nil {
		c.sendStatus(StatusError)
		c.sendError(c.lastError)
	} else {
		c.sendStatus(StatusDisconnected)
	}

	c.cleanup()
	close(c.done)
}

func (c *Client) waitForConnection(ctx context.Context) error {
	for {
		select {
		case s, ok := <-c.status:
			if !ok {
				return ErrConnectionFailed
			}
			switch s {
			case StatusConnected:
				return nil
			case StatusError, StatusDisconnected:
				c.dataMu.Lock()
				last := c.lastError
				c.dataMu.Unlock()
				if last != nil {
					return last
				}
				return ErrConnectionFailed
			}
		case err := <-c.errors:
			return err
		case <-ctx.Done():
			_ = c.Disconnect()
			return ErrTimeout
		}
	}
}

func (c *Client) prepare() error {
	dir, err := os.MkdirTemp("", "openvpn-*")
	if err != nil {
		return err
	}
	c.dir = dir

	if err := os.WriteFile(filepath.Join(dir, "openvpn.conf"), c.config, 0o600); err != nil {
		c.cleanup()
		return err
	}
	if c.username != "" {
		auth := c.username + "\n" + c.password + "\n"
		if err := os.WriteFile(filepath.Join(dir, "auth"), []byte(auth), 0o600); err != nil {
			c.cleanup()
			return err
		}
	}
	mgmt, err := newManagementInterface(dir)
	if err != nil {
		c.cleanup()
		return err
	}
	c.mgmt = mgmt
	return nil
}

func (c *Client) processArgs() []string {
	args := []string{"--config", filepath.Join(c.dir, "openvpn.conf")}
	if c.username != "" {
		args = append(args, "--auth-user-pass", filepath.Join(c.dir, "auth"), "--auth-nocache")
	}
	return append(args, c.mgmt.args...)
}

func (c *Client) cleanup() {
	c.dataMu.Lock()
	if c.closed {
		c.dataMu.Unlock()
		return
	}
	c.closed = true
	logs, status, errors := c.logs, c.status, c.errors
	c.dataMu.Unlock()

	if c.mgmt != nil {
		c.mgmt.Close()
	}
	if c.proc != nil && c.proc.pidfile != "" {
		_ = os.Remove(c.proc.pidfile)
	}
	if c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
	close(logs)
	close(status)
	close(errors)
}

func (c *Client) sendLog(line string) {
	c.dataMu.Lock()
	if err := detectLogError(line); err != nil {
		c.lastError = err
	}
	c.dataMu.Unlock()

	select {
	case c.logs <- line:
	default:
	}
}

func (c *Client) sendStatus(s Status) {
	c.dataMu.Lock()
	c.currentStatus = s
	c.dataMu.Unlock()

	select {
	case c.status <- s:
	default:
	}
}

func (c *Client) sendError(err error) {
	if err == nil {
		return
	}
	select {
	case c.errors <- err:
	default:
	}
}
