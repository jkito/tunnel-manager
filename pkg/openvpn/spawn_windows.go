//go:build windows

package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/Microsoft/go-winio"
)

// interactiveServicePipe is the named pipe exposed by the official
// OpenVPN interactive service.
const interactiveServicePipe = `\\.\pipe\openvpn\service`

func checkBinary() error { return nil }

type process struct {
	pid     int
	conn    net.Conn
	pidfile string // set when this side owns the pidfile
}

// startProcess asks the interactive service to start openvpn with the
// given arguments. The service streams openvpn's output back over the
// same pipe.
func startProcess(ctx context.Context, args []string) (*process, error) {
	conn, err := winio.DialPipeContext(ctx, interactiveServicePipe)
	if err != nil {
		return nil, fmt.Errorf("openvpn: dialing interactive service: %w", err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		conn.Close()
		return nil, err
	}

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if _, err := rw.Write(serviceRequest(cwd, strings.Join(args, " "))); err != nil {
		conn.Close()
		return nil, fmt.Errorf("openvpn: writing to interactive service: %w", err)
	}
	if err := rw.Flush(); err != nil {
		conn.Close()
		return nil, err
	}

	status, err := rw.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("openvpn: reading interactive service response: %w", err)
	}
	pidLine, err := rw.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("openvpn: reading interactive service response: %w", err)
	}

	pid, err := serviceResponse([]byte(status), []byte(pidLine))
	if err != nil {
		conn.Close()
		return nil, err
	}
	p := &process{pid: pid, conn: conn}
	if err := os.WriteFile(PidfilePath(), []byte(strconv.Itoa(pid)), 0o644); err == nil {
		p.pidfile = PidfilePath()
	}
	return p, nil
}

func (p *process) Pid() int { return p.pid }

// Kill closes the pipe: the interactive service terminates openvpn
// when its client disconnects.
func (p *process) Kill() error { return p.conn.Close() }

// watch streams the openvpn output the service pipes back and returns
// once it ends, which happens when the process exits.
func (p *process) watch(sendLog func(string)) error {
	scanner := bufio.NewScanner(p.conn)
	for scanner.Scan() {
		sendLog(scanner.Text())
	}
	return nil
}
