//go:build darwin

package helper

func NewClient() Client {
	return NewUnixClient(DefaultSocketPath)
}
