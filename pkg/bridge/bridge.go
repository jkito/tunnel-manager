package bridge

import "errors"

var ErrNotImplemented = errors.New("bridge: not implemented")

type Manager struct{}

func New() *Manager {
	return &Manager{}
}

func (m *Manager) Start() error { return ErrNotImplemented }
func (m *Manager) Stop() error  { return ErrNotImplemented }
