package openvpn

import (
	"bytes"
	"strings"
	"testing"
)

func TestServiceRequest(t *testing.T) {
	req := serviceRequest(`C:\leap`, "--config x.ovpn --management 127.0.0.1 1234 pw")

	want := bytes.Join([][]byte{
		encodeUTF16(`C:\leap`), encodeUTF16("--config x.ovpn --management 127.0.0.1 1234 pw"), encodeUTF16("\n"),
	}, nil)
	if !bytes.Equal(req, want) {
		t.Errorf("serviceRequest mismatch:\n got %x\nwant %x", req, want)
	}

	// each field is NUL-terminated UTF-16LE
	fields := strings.Split(string(decodeUTF16(req)), "\x00")
	if len(fields) != 3 || fields[0] != `C:\leap` || !strings.HasPrefix(fields[1], "--config") || fields[2] != "\n" {
		t.Errorf("unexpected decoded fields: %q", fields)
	}
}

func TestServiceResponse(t *testing.T) {
	pid, err := serviceResponse(encodeUTF16("0\r\n"), encodeUTF16("4242\n"))
	if err != nil || pid != 4242 {
		t.Errorf("serviceResponse ok-case = (%d, %v), want (4242, nil)", pid, err)
	}

	if _, err := serviceResponse(encodeUTF16("1\n"), encodeUTF16("4242\n")); err == nil {
		t.Error("expected error for nonzero status")
	}
	if _, err := serviceResponse(encodeUTF16("0\n"), encodeUTF16("nope\n")); err == nil {
		t.Error("expected error for invalid pid")
	}
	if _, err := serviceResponse(encodeUTF16("0\n"), encodeUTF16("0\n")); err == nil {
		t.Error("expected error for zero pid")
	}
}
