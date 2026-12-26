package openvpn

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestAuthenticate verifies the handshake against a scripted peer,
// including that the ">INFO" banner arriving in the same segment as
// the success reply is left for the demuxer.
func TestAuthenticate(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		pw := make([]byte, len("secretpw\n"))
		if _, err := io.ReadFull(server, pw); err != nil || string(pw) != "secretpw\n" {
			server.Close()
			return
		}
		server.Write([]byte("ENTER PASSWORD:SUCCESS: password is correct\r\n>INFO:OpenVPN Management Interface"))
	}()

	if err := authenticate(client, "secretpw"); err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	banner := ">INFO:OpenVPN Management Interface"
	rest := make([]byte, len(banner))
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(client, rest); err != nil {
		t.Fatalf("reading remaining banner: %v", err)
	}
	if string(rest) != banner {
		t.Errorf("banner consumed by authenticate: %q", rest)
	}
}

func TestAuthenticateWrongPassword(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		pw := make([]byte, 64)
		server.Read(pw)
		server.Close()
	}()

	if err := authenticate(client, "wrongpass"); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestAuthenticateBadReply(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		pw := make([]byte, 64)
		server.Read(pw)
		server.Write([]byte("ERROR: bad password\r\n"))
	}()

	err := authenticate(client, "secretpw")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}
