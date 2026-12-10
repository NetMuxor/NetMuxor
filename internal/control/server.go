package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"netmuxor/internal/mux"
)

// StatusProvider supplies live status for managed networks.
type StatusProvider interface {
	Status(ctx context.Context) []mux.NetworkStatus
}

// Server exposes a local Unix-socket HTTP API for `netmuxor status`.
type Server struct {
	socketPath string
	provider   StatusProvider
	ln         net.Listener
	httpSrv    *http.Server
}

// StartServer listens on socketPath (mode 0600), removing any stale socket file first.
func StartServer(socketPath string, provider StatusProvider) (*Server, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("create control socket dir: %w", err)
	}
	if _, err := os.Stat(socketPath); err == nil {
		// Check if another daemon is already actively listening.
		if conn, dialErr := net.DialTimeout("unix", socketPath, 300*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("control socket %q is already active (is netmuxor already running?)", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("remove stale control socket %q: %w", socketPath, err)
		}
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod control socket %q: %w", socketPath, err)
	}

	muxHTTP := http.NewServeMux()
	muxHTTP.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		statuses := provider.Status(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(statuses)
	})

	srv := &Server{
		socketPath: socketPath,
		provider:   provider,
		ln:         ln,
		httpSrv:    &http.Server{Handler: muxHTTP},
	}

	go func() {
		err := srv.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "[netmuxor/control] serve error: %v\n", err)
		}
	}()

	return srv, nil
}

// Close shuts down the control socket server and removes the socket file.
func (s *Server) Close(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.socketPath)
	return err
}

// ClientStatus queries the running NetMuxor daemon via its Unix control socket.
func ClientStatus(ctx context.Context, socketPath string) ([]mux.NetworkStatus, error) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://netmuxor/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query control socket %q: %w", socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control socket returned HTTP %d", resp.StatusCode)
	}

	var statuses []mux.NetworkStatus
	if err := json.NewDecoder(resp.Body).Decode(&statuses); err != nil {
		return nil, fmt.Errorf("decode status response: %w", err)
	}
	return statuses, nil
}
