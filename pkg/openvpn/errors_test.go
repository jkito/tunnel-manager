package openvpn

import (
	"errors"
	"testing"
)

func TestDetectLogError(t *testing.T) {
	cases := []struct {
		line string
		want error
	}{
		{"AUTH_FAILED", ErrInvalidCredentials},
		{"auth-failure detected", ErrInvalidCredentials},
		{"Connection refused", ErrConnectionFailed},
		{"Permission denied", ErrConnectionFailed},
		{"TLS Error occurred", ErrConnectionFailed},
		{"error parsing ca certificate", ErrConnectionFailed},
		{"Cannot load certificate file", ErrConnectionFailed},
		{"everything is fine", nil},
		{"", nil},
	}
	for _, tc := range cases {
		got := detectLogError(tc.line)
		if !errors.Is(got, tc.want) {
			t.Errorf("detectLogError(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}
