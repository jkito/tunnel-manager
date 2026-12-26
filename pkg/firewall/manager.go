package firewall

import (
	"context"
	"errors"
	"time"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/drivers"
)

type Manager struct {
	runner Runner
	driver drivers.Driver
}

func New() (*Manager, error) {
	return NewWithRunner(ExecRunner{})
}

func NewWithRunner(runner Runner) (*Manager, error) {
	driver, err := drivers.Detect(runner)
	if err != nil {
		return nil, err
	}
	return NewWithDriver(driver, runner), nil
}

func NewWithDriver(driver drivers.Driver, runner Runner) *Manager {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Manager{runner: runner, driver: driver}
}

func (m *Manager) DriverName() string {
	return m.driver.Name()
}

func (m *Manager) Start(ctx context.Context, opts Options) error {
	cfg, err := resolve(ctx, opts, m.runner)
	if err != nil {
		return err
	}
	plan, err := buildPlan(cfg)
	if err != nil {
		return err
	}
	if err := enableForwarding(ctx, m.runner); err != nil {
		return err
	}
	if err := m.driver.Apply(ctx, plan); err != nil {
		if !opts.Restart {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = m.driver.Stop(cleanupCtx)
		}
		return err
	}
	return nil
}

func (m *Manager) Stop(ctx context.Context) error {
	return m.driver.Stop(ctx)
}

func (m *Manager) Status(ctx context.Context) (bool, error) {
	return m.driver.Status(ctx)
}

var errUnsupportedPlatform = errors.New("firewall: platform not supported")
