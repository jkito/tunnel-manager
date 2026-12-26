package tunnelmanager_test

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"0xacab.org/leap/menshen/pkg/models"
	tunnelmanager "0xacab.org/leap/tunnel-manager/pkg/tunnel-manager"
)

var cert = []byte("<key>\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n</key>\n<cert>\n-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n</cert>\n")

func mustManager(t *testing.T, gateway models.Gateway, bridge *models.Bridge) *tunnelmanager.TunnelManager {
	t.Helper()
	if _, err := exec.LookPath("openvpn"); err != nil {
		t.Skip("openvpn binary not found in PATH")
	}
	manager, err := tunnelmanager.New(gateway, bridge, cert)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return manager
}

func TestUsingBridge(t *testing.T) {
	gateway := models.Gateway{IPAddr: "1.2.3.4", Port: 443, Transport: "tcp"}
	if mustManager(t, gateway, nil).UsingBridge() {
		t.Error("plain gateway should not use the bridge")
	}
	if !mustManager(t, gateway, &models.Bridge{Host: "bridge.test"}).UsingBridge() {
		t.Error("bridge gateway should use the bridge")
	}
}

func TestGetDNSIP(t *testing.T) {
	udp := mustManager(t, models.Gateway{IPAddr: "1.2.3.4", Port: 1194, Transport: "udp"}, nil)
	if got, want := udp.GetDNSIP(), netip.MustParseAddr(tunnelmanager.NameserverUDP); got != want {
		t.Errorf("udp DNS = %s, want %s", got, want)
	}
	tcp := mustManager(t, models.Gateway{IPAddr: "1.2.3.4", Port: 443, Transport: "tcp"}, nil)
	if got, want := tcp.GetDNSIP(), netip.MustParseAddr(tunnelmanager.NameserverTCP); got != want {
		t.Errorf("tcp DNS = %s, want %s", got, want)
	}
}

func TestConnectValidation(t *testing.T) {
	gateway := models.Gateway{IPAddr: "1.2.3.4", Port: 443, Transport: "tcp"}
	if _, err := exec.LookPath("openvpn"); err != nil {
		t.Skip("openvpn binary not found in PATH")
	}

	managers := map[string]*tunnelmanager.TunnelManager{}
	for name, gw := range map[string]models.Gateway{
		"bridge":        gateway,
		"bad ip":        {IPAddr: "nope", Port: 443, Transport: "tcp"},
		"bad port":      {IPAddr: "1.2.3.4", Transport: "tcp"},
		"bad transport": {IPAddr: "1.2.3.4", Port: 443, Transport: "kcp"},
		"bad cert":      gateway,
	} {
		manager, err := tunnelmanager.New(gw, nil, cert)
		if err != nil {
			t.Fatalf("New(%s): %v", name, err)
		}
		managers[name] = manager
	}

	// the bridge case needs a manager with a bridge set
	bridged, err := tunnelmanager.New(gateway, &models.Bridge{Host: "bridge.test"}, cert)
	if err != nil {
		t.Fatalf("New(bridge): %v", err)
	}
	managers["bridge"] = bridged

	// the bad cert case needs junk material
	brokenCert, err := tunnelmanager.New(gateway, nil, []byte("junk"))
	if err != nil {
		t.Fatalf("New(broken cert): %v", err)
	}
	managers["bad cert"] = brokenCert

	wantMsg := map[string]string{
		"bridge":        "bridge",
		"bad ip":        "invalid gateway ip",
		"bad port":      "invalid gateway port",
		"bad transport": "unsupported gateway transport",
		"bad cert":      "missing key or certificate",
	}
	for name, manager := range managers {
		err := manager.Connect(context.Background())
		if err == nil {
			t.Errorf("%s: expected error", name)
			continue
		}
		if got := err.Error(); !strings.Contains(got, wantMsg[name]) {
			t.Errorf("%s: got %q, want it to contain %q", name, got, wantMsg[name])
		}
	}
}

func TestStatusBeforeConnect(t *testing.T) {
	manager := mustManager(t, models.Gateway{IPAddr: "1.2.3.4", Port: 443, Transport: "tcp"}, nil)
	status, err := manager.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status != tunnelmanager.StatusDisconnected {
		t.Errorf("status = %s, want disconnected", status)
	}
	if manager.LogsChan() == nil || manager.StatusChan() == nil {
		t.Error("channels should be available before Connect")
	}
}
