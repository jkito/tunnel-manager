//go:build windows

package helper

// NewClient returns the helper client over the local unix socket.
func NewClient() Client {
	return NewUnixClient(DefaultSocketPath)
}
