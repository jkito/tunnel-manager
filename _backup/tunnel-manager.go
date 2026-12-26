// Backup reference for the user-facing TunnelManager API. It moved out of
// this library: bitmask-core pieces the modules together and owns that
// abstraction. The cmd/tunnel-manager CLI shows the direct wiring.

// Package tunnelmanager is the user facing API of the tunnel manager:
// given a gateway and the openvpn cert material it sets up the VPN
// tunnel with the firewall rules that lock all traffic to it.
package tunnelmanager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"0xacab.org/leap/menshen/pkg/models"
	"0xacab.org/leap/tunnel-manager/pkg/firewall"
	"0xacab.org/leap/tunnel-manager/pkg/helper"
	"0xacab.org/leap/tunnel-manager/pkg/openvpn"
)

const (
	NameserverTCP = firewall.NameserverTCP
	NameserverUDP = firewall.NameserverUDP
)

type Status = openvpn.Status

const (
	StatusDisconnected = openvpn.StatusDisconnected
	StatusConnecting   = openvpn.StatusConnecting
	StatusConnected    = openvpn.StatusConnected
	StatusReconnecting = openvpn.StatusReconnecting
	StatusError        = openvpn.StatusError
)

// ErrBridgeUnsupported is returned until the obfsvpn bridge lands.
var ErrBridgeUnsupported = errors.New("tunnel-manager: bridge support is not implemented yet")

type TunnelManager struct {
	gateway models.Gateway
	bridge  *models.Bridge
	cert    []byte
	helper  helper.Client
	vpn     *openvpn.Client
}

// New returns a TunnelManager for a gateway and, optionally, a bridge.
// The cert is the menshen /openvpn/cert blob.
func New(gateway models.Gateway, bridge *models.Bridge, cert []byte) (*TunnelManager, error) {
	vpn, err := openvpn.New()
	if err != nil {
		return nil, err
	}
	return &TunnelManager{
		gateway: gateway,
		bridge:  bridge,
		cert:    cert,
		helper:  helper.NewClient(),
		vpn:     vpn,
	}, nil
}

// Connect raises the firewall first, then starts openvpn and blocks
// until the tunnel is connected. If openvpn fails, the firewall is
// rolled back so no traffic leaks.
func (t *TunnelManager) Connect(ctx context.Context) error {
	if t.bridge != nil {
		return ErrBridgeUnsupported
	}
	gateway, err := tunnelGateway(t.gateway)
	if err != nil {
		return err
	}
	config, err := openvpn.BuildConfig(gateway, t.cert)
	if err != nil {
		return err
	}

	if err := t.helper.Start(ctx, helper.StartRequest{
		Gateways:   []string{t.gateway.IPAddr},
		Nameserver: t.nameserver(),
	}); err != nil {
		return err
	}

	t.vpn.SetConfig(config)
	if err := t.vpn.Connect(ctx); err != nil {
		_ = t.helper.Stop(context.Background())
		return err
	}
	return nil
}

// Disconnect stops openvpn and takes the firewall down.
func (t *TunnelManager) Disconnect(ctx context.Context) error {
	if t.vpn != nil {
		if err := t.vpn.Disconnect(); err != nil {
			return err
		}
	}
	return t.helper.Stop(ctx)
}

func (t *TunnelManager) Reconnect(ctx context.Context) error {
	if err := t.Disconnect(ctx); err != nil {
		return err
	}
	return t.Connect(ctx)
}

func (t *TunnelManager) Status() (Status, error) {
	return t.vpn.Status(), nil
}

// LogsChan and StatusChan expose the live openvpn output.
func (t *TunnelManager) LogsChan() <-chan string   { return t.vpn.LogsChan() }
func (t *TunnelManager) StatusChan() <-chan Status { return t.vpn.StatusChan() }

func (t *TunnelManager) UsingBridge() bool {
	return t.bridge != nil
}

// GetDNSIP returns the VPN nameserver for the gateway's transport.
func (t *TunnelManager) GetDNSIP() netip.Addr {
	return netip.MustParseAddr(t.nameserver())
}

func (t *TunnelManager) nameserver() string {
	if strings.EqualFold(t.gateway.Transport, "udp") {
		return NameserverUDP
	}
	return NameserverTCP
}

func tunnelGateway(g models.Gateway) (openvpn.Gateway, error) {
	ip, err := netip.ParseAddr(g.IPAddr)
	if err != nil || !ip.Is4() {
		return openvpn.Gateway{}, fmt.Errorf("tunnel-manager: invalid gateway ip %q", g.IPAddr)
	}
	if g.Port <= 0 || g.Port > 65535 {
		return openvpn.Gateway{}, fmt.Errorf("tunnel-manager: invalid gateway port %d", g.Port)
	}
	protocol := strings.ToLower(g.Transport)
	if protocol != "udp" && protocol != "tcp" {
		return openvpn.Gateway{}, fmt.Errorf("tunnel-manager: unsupported gateway transport %q", g.Transport)
	}
	return openvpn.Gateway{IP: ip, Port: g.Port, Protocol: protocol}, nil
}
