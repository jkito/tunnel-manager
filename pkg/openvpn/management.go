package openvpn

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/NordSecurity/gopenvpn/openvpn"
)

const authSuccessReply = "SUCCESS: password is correct"

// ManagementInterface listens for the OpenVPN management connection,
// authenticates it with a per-run password, and reports state changes
// as Status values. It wraps the gopenvpn client, which never leaks
// past this package.
type ManagementInterface struct {
	listener net.Listener
	password string
	args     []string // openvpn arguments pointing at this listener

	mu     sync.Mutex
	client *openvpn.MgmtClient
}

// newManagementInterface creates the listener and the password file
// openvpn is started with. The listener must exist before openvpn
// spawns: openvpn exits when it cannot connect at startup.
func newManagementInterface(dir string) (*ManagementInterface, error) {
	password, err := generatePassword()
	if err != nil {
		return nil, err
	}
	pwFile := filepath.Join(dir, "mgmt.pw")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		return nil, err
	}
	listener, args, err := listenManagement(pwFile)
	if err != nil {
		return nil, err
	}
	return &ManagementInterface{listener: listener, password: password, args: args}, nil
}

// serve accepts the OpenVPN management connection and reports its
// state events through onStatus until the connection closes. Errors
// are not surfaced: every management failure also kills the process,
// which the process monitor reports.
func (m *ManagementInterface) serve(onStatus func(Status)) error {
	conn, err := m.listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := authenticate(conn, m.password); err != nil {
		return err
	}

	events := make(chan openvpn.Event, 10)
	client := openvpn.NewClient(conn, events)
	m.mu.Lock()
	m.client = client
	m.mu.Unlock()

	if err := client.SetStateEvents(true); err != nil {
		return err
	}
	for event := range events {
		switch e := event.(type) {
		case *openvpn.StateEvent:
			if status, ok := statusFromState(e.NewState()); ok {
				onStatus(status)
			}
		case *openvpn.FatalEvent:
			onStatus(StatusError)
		}
	}
	return nil
}

// SendSignal sends a signal to the OpenVPN process through the
// management interface, e.g. SIGTERM for a graceful stop.
func (m *ManagementInterface) SendSignal(name string) error {
	m.mu.Lock()
	client := m.client
	m.mu.Unlock()
	if client == nil {
		return fmt.Errorf("openvpn: no management client")
	}
	return client.SendSignal(name)
}

func (m *ManagementInterface) Close() error {
	m.mu.Lock()
	client := m.client
	m.client = nil
	m.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
	return m.listener.Close()
}

func generatePassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(buf), nil
}

// authenticate performs the management interface password handshake.
// It reads single bytes so the ">INFO" banner that can arrive in the
// same segment as the reply stays in the socket buffer for the demuxer.
func authenticate(conn net.Conn, password string) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	defer conn.SetDeadline(time.Time{})

	if _, err := conn.Write([]byte(password + "\n")); err != nil {
		return err
	}

	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, b); err != nil {
			return fmt.Errorf("%w: %s", ErrManagementAuth, err)
		}
		if b[0] == '\n' {
			if bytes.Contains(line, []byte(authSuccessReply)) {
				return nil
			}
			return fmt.Errorf("%w: unexpected reply %q", ErrManagementAuth, line)
		}
		line = append(line, b[0])
		if len(line) > 4096 {
			return fmt.Errorf("%w: reply too long", ErrManagementAuth)
		}
	}
}
