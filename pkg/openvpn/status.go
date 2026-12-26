package openvpn

type Status string

const (
	StatusDisconnected Status = "disconnected"
	StatusConnecting   Status = "connecting"
	StatusConnected    Status = "connected"
	StatusReconnecting Status = "reconnecting"
	StatusError        Status = "error"
)

// statusFromState maps an OpenVPN management interface state to a
// Status. The second return value reports whether the state is known.
func statusFromState(state string) (Status, bool) {
	switch state {
	case "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		return StatusConnecting, true
	case "CONNECTED":
		return StatusConnected, true
	case "RECONNECTING":
		return StatusReconnecting, true
	case "EXITING":
		return StatusDisconnected, true
	}
	return "", false
}
