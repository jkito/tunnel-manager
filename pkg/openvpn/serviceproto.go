package openvpn

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The interactive service speaks UTF-16LE over its named pipe: every
// request string is NUL-terminated, the request is cwd, options and a
// newline; the response carries a status line followed by the pid line.

func encodeUTF16(s string) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, utf16.Encode([]rune(s+"\x00")))
	return b.Bytes()
}

func serviceRequest(cwd, options string) []byte {
	return bytes.Join([][]byte{
		encodeUTF16(cwd), encodeUTF16(options), encodeUTF16("\n"),
	}, nil)
}

func decodeUTF16(b []byte) string {
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u16)), "\x00")
}

// serviceOK reports whether the first reply line announces success.
func serviceOK(status []byte) bool {
	return strings.TrimSpace(decodeUTF16(status)) == "0"
}

// servicePid parses the pid line of a successful reply.
func servicePid(line []byte) (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(decodeUTF16(line)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("openvpn: interactive service returned invalid pid")
	}
	return pid, nil
}

// serviceError formats the failure reply: the error code, the failing
// call and the system message, one per line.
func serviceError(status, call, message []byte) error {
	return fmt.Errorf("openvpn: interactive service %s: %s (%s)",
		strings.TrimSpace(decodeUTF16(call)), strings.TrimSpace(decodeUTF16(message)),
		strings.TrimSpace(decodeUTF16(status)))
}
