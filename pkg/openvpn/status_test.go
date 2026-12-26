package openvpn

import "testing"

func TestStatusFromState(t *testing.T) {
	cases := []struct {
		state string
		want  Status
		ok    bool
	}{
		{"CONNECTING", StatusConnecting, true},
		{"WAIT", StatusConnecting, true},
		{"AUTH", StatusConnecting, true},
		{"GET_CONFIG", StatusConnecting, true},
		{"ASSIGN_IP", StatusConnecting, true},
		{"ADD_ROUTES", StatusConnecting, true},
		{"CONNECTED", StatusConnected, true},
		{"RECONNECTING", StatusReconnecting, true},
		{"EXITING", StatusDisconnected, true},
		{"SOMETHING_NEW", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := statusFromState(tc.state)
		if got != tc.want || ok != tc.ok {
			t.Errorf("statusFromState(%q) = (%s, %v), want (%s, %v)", tc.state, got, ok, tc.want, tc.ok)
		}
	}
}
