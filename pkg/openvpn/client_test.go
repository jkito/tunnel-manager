package openvpn

import (
	"reflect"
	"testing"
)

func TestProcessArgs(t *testing.T) {
	c := &Client{dir: "/tmp/openvpn-x", username: "user"}
	c.mgmt = &ManagementInterface{args: []string{
		"--management", "/tmp/openvpn-x/mgmt.sock", "unix", "/tmp/openvpn-x/mgmt.pw", "--management-client",
	}}

	got := c.processArgs()
	want := []string{
		"--config", "/tmp/openvpn-x/openvpn.conf",
		"--auth-user-pass", "/tmp/openvpn-x/auth", "--auth-nocache",
		"--management", "/tmp/openvpn-x/mgmt.sock", "unix", "/tmp/openvpn-x/mgmt.pw", "--management-client",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("processArgs:\n got %v\nwant %v", got, want)
	}

	c.username = ""
	got = c.processArgs()
	want = append([]string{"--config", "/tmp/openvpn-x/openvpn.conf"}, want[5:]...)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("processArgs without credentials:\n got %v\nwant %v", got, want)
	}
}
