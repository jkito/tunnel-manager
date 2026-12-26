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

func TestServiceReply(t *testing.T) {
	if !serviceOK(encodeUTF16("0\r\n")) {
		t.Error("expected status 0 to be ok")
	}
	if serviceOK(encodeUTF16("0x00000543\n")) {
		t.Error("expected error status to not be ok")
	}

	pid, err := servicePid(encodeUTF16("4242\n"))
	if err != nil || pid != 4242 {
		t.Errorf("servicePid ok-case = (%d, %v), want (4242, nil)", pid, err)
	}
	if _, err := servicePid(encodeUTF16("nope\n")); err == nil {
		t.Error("expected error for invalid pid")
	}
	if _, err := servicePid(encodeUTF16("0\n")); err == nil {
		t.Error("expected error for zero pid")
	}
}

func TestServiceError(t *testing.T) {
	err := serviceError(
		encodeUTF16("0x00000543\n"),
		encodeUTF16("OpenThreadToken\n"),
		encodeUTF16("An attempt was made to reference a token that does not exist.\n"),
	)
	msg := err.Error()
	for _, want := range []string{"0x00000543", "OpenThreadToken", "token that does not exist"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing %q", msg, want)
		}
	}

	// missing diagnostic lines must not break the formatting
	err = serviceError(encodeUTF16("0x00000543\n"), nil, nil)
	if !strings.Contains(err.Error(), "0x00000543") {
		t.Errorf("error %q missing the code", err)
	}
}
