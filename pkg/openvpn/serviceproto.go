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

// serviceResponse parses the two response lines: the first must be
// "0" (success), the second is the pid of the started process.
func serviceResponse(status, pidLine []byte) (int, error) {
	if s := strings.TrimSpace(decodeUTF16(status)); s != "0" {
		return 0, fmt.Errorf("openvpn: interactive service reported %q", s)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(decodeUTF16(pidLine)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("openvpn: interactive service returned invalid pid")
	}
	return pid, nil
}
