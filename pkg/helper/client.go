package helper

import "context"

type StartRequest struct {
	Gateways   []string `json:"gateways"`
	Nameserver string   `json:"nameserver,omitempty"`
}

type OpenVPNStartRequest struct {
	Config   string `json:"config"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type Client interface {
	Start(ctx context.Context, req StartRequest) error
	Stop(ctx context.Context) error
	Status(ctx context.Context) (bool, error)

	OpenVPNStart(ctx context.Context, req OpenVPNStartRequest) error
	OpenVPNStop(ctx context.Context) error
	OpenVPNStatus(ctx context.Context) (string, error)
}
