//go:build darwin || windows

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

type unixClient struct {
	http *http.Client
}

func NewUnixClient(socketPath string) Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	// the openvpn start handler can hold the request for its whole
	// connect window plus the stop fallbacks: stay above that
	return &unixClient{http: &http.Client{Transport: transport, Timeout: 60 * time.Second}}
}

func (c *unixClient) Start(ctx context.Context, req StartRequest) error {
	return c.do(ctx, http.MethodPost, "/firewall/start", req, nil)
}

func (c *unixClient) Stop(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/firewall/stop", nil, nil)
}

func (c *unixClient) Status(ctx context.Context) (bool, error) {
	var resp struct {
		Up bool `json:"up"`
	}
	if err := c.do(ctx, http.MethodGet, "/firewall/status", nil, &resp); err != nil {
		return false, err
	}
	return resp.Up, nil
}

func (c *unixClient) OpenVPNStart(ctx context.Context, req OpenVPNStartRequest) error {
	return c.do(ctx, http.MethodPost, "/openvpn/start", req, nil)
}

func (c *unixClient) OpenVPNStop(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/openvpn/stop", nil, nil)
}

func (c *unixClient) OpenVPNStatus(ctx context.Context) (string, error) {
	var resp struct {
		Status string `json:"status"`
	}
	if err := c.do(ctx, http.MethodGet, "/openvpn/status", nil, &resp); err != nil {
		return "", err
	}
	return resp.Status, nil
}

func (c *unixClient) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		if errResp.Error != "" {
			return fmt.Errorf("helper: %s", errResp.Error)
		}
		return fmt.Errorf("helper: unexpected status %s", resp.Status)
	}

	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
