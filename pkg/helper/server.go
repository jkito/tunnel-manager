package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"0xacab.org/leap/tunnel-manager/pkg/firewall"
)

const maxBodyBytes = 1 << 20

type Firewall interface {
	Start(context.Context, firewall.Options) error
	Stop(context.Context) error
	Status(context.Context) (bool, error)
}

type OpenVPN interface {
	Start(ctx context.Context, config []byte, username, password string) error
	Stop(ctx context.Context) error
	Status() string
}

var errOpenVPNUnavailable = errors.New("helper: openvpn is not configured")

type ServerConfig struct {
	SocketPath  string
	SocketUID   uint32
	SocketGID   int
	Debug       bool
	Version     string
	PeerChecker PeerChecker
}

type Server struct {
	firewall Firewall
	openvpn  OpenVPN
	cfg      ServerConfig
}

func NewServer(fw Firewall, vpn OpenVPN, cfg ServerConfig) *Server {
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultSocketPath
	}
	if cfg.SocketUID == 0 {
		cfg.SocketUID = uint32(os.Getuid())
	}
	if cfg.SocketGID == 0 {
		cfg.SocketGID = os.Getgid()
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	return &Server{firewall: fw, openvpn: vpn, cfg: cfg}
}

func (s *Server) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(s.cfg.SocketPath)
	listener, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return err
	}
	defer listener.Close()

	if err := os.Chmod(s.cfg.SocketPath, 0o660); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(s.cfg.SocketPath, 0, s.cfg.SocketGID); err != nil {
			return err
		}
	}

	checker := s.cfg.PeerChecker
	if checker == nil {
		checker = newPeerChecker(s.cfg.SocketUID)
	}

	server := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// the openvpn start handler can take the whole connect window
		// plus its stop fallbacks before responding
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	err = server.Serve(&checkingListener{Listener: listener, checker: checker})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/firewall/start", s.handleStart)
	mux.HandleFunc("/firewall/stop", s.handleStop)
	mux.HandleFunc("/firewall/status", s.handleStatus)
	mux.HandleFunc("/openvpn/start", s.handleOpenVPNStart)
	mux.HandleFunc("/openvpn/stop", s.handleOpenVPNStop)
	mux.HandleFunc("/openvpn/status", s.handleOpenVPNStatus)
	mux.HandleFunc("/version", s.handleVersion)
	return mux
}

type startRequest struct {
	Gateways   []string `json:"gateways"`
	Nameserver string   `json:"nameserver"`
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	defer r.Body.Close()

	var req startRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	gateways := make([]netip.Addr, 0, len(req.Gateways))
	if len(req.Gateways) > 64 {
		writeError(w, http.StatusBadRequest, errors.New("too many gateways"))
		return
	}
	for _, value := range req.Gateways {
		gateway, err := netip.ParseAddr(value)
		if err != nil || !gateway.Is4() {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid gateway %q", value))
			return
		}
		gateways = append(gateways, gateway)
	}
	if len(gateways) == 0 {
		writeError(w, http.StatusBadRequest, errors.New("at least one gateway is required"))
		return
	}

	var nameserver netip.Addr
	if req.Nameserver != "" {
		address, err := netip.ParseAddr(req.Nameserver)
		if err != nil || !address.Is4() {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid nameserver %q", req.Nameserver))
			return
		}
		nameserver = address
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := s.firewall.Start(ctx, firewall.Options{
		Gateways:   gateways,
		Nameserver: nameserver,
		Debug:      s.cfg.Debug,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.firewall.Stop(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	up, err := s.firewall.Status(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"up": up})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"version": s.cfg.Version})
}

type openVPNStartRequest struct {
	Config   string `json:"config"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (s *Server) handleOpenVPNStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.openvpn == nil {
		writeError(w, http.StatusServiceUnavailable, errOpenVPNUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	defer r.Body.Close()

	var req openVPNStartRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Config == "" {
		writeError(w, http.StatusBadRequest, errors.New("config is required"))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.openvpn.Start(ctx, []byte(req.Config), req.Username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOpenVPNStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.openvpn == nil {
		writeError(w, http.StatusServiceUnavailable, errOpenVPNUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.openvpn.Stop(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOpenVPNStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.openvpn == nil {
		writeError(w, http.StatusServiceUnavailable, errOpenVPNUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": s.openvpn.Status()})
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type PeerChecker interface {
	Check(net.Conn) error
}

type allowUID struct {
	uid func() (uint32, error)
}

func (a allowUID) Check(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("helper: not a unix connection")
	}
	uid, err := peerUID(unixConn)
	if err != nil {
		return err
	}
	allowed, err := a.uid()
	if err != nil {
		return err
	}
	if uid == 0 || uid == allowed {
		return nil
	}
	return fmt.Errorf("helper: peer uid %d not allowed", uid)
}

type checkingListener struct {
	net.Listener
	checker PeerChecker
}

func (l *checkingListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := l.checker.Check(conn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}
