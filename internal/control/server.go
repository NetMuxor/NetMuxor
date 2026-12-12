package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"netmuxor/internal/mux"
)

// StatusProvider supplies live status and route explanations for
// managed networks.
type StatusProvider interface {
	Status(ctx context.Context) []mux.NetworkStatus
	Explain(host string) mux.Decision
}

// ReloadFunc re-reads the daemon's config and applies it live.
type ReloadFunc func(ctx context.Context) error

// Server exposes a local Unix-socket HTTP API for `netmuxor status`,
// `netmuxor route`, and `netmuxor reload`.
type Server struct {
	socketPath string
	provider   StatusProvider
	reload     ReloadFunc
	ln         net.Listener
	httpSrv    *http.Server
}

// StartServer listens on socketPath (mode 0600), removing any stale socket file first.
func StartServer(socketPath string, provider StatusProvider, reload ReloadFunc) (*Server, error) {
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

	srv := &Server{
		socketPath: socketPath,
		provider:   provider,
		reload:     reload,
		ln:         ln,
	}

	muxHTTP := http.NewServeMux()
	muxHTTP.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, provider.Status(r.Context()))
	})
	muxHTTP.HandleFunc("/route", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		host := r.URL.Query().Get("host")
		if host == "" {
			http.Error(w, "missing ?host=", http.StatusBadRequest)
			return
		}
		writeJSON(w, provider.Explain(host))
	})
	muxHTTP.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if srv.reload == nil {
			http.Error(w, "reload not supported by this daemon", http.StatusNotImplemented)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		if err := srv.reload(ctx); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"reloaded": true})
	})

	srv.httpSrv = &http.Server{
		Handler:           muxHTTP,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		err := srv.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "[netmuxor/control] serve error: %v\n", err)
		}
	}()

	return srv, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Close shuts down the control socket server and removes the socket file.
func (s *Server) Close(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.socketPath)
	return err
}

func client(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 65 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func doJSON(ctx context.Context, socketPath, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://netmuxor"+path, nil)
	if err != nil {
		return err
	}
	resp, err := client(socketPath).Do(req)
	if err != nil {
		return fmt.Errorf("query control socket %q: %w", socketPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read control response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control socket returned HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode control response: %w", err)
		}
	}
	return nil
}

// ClientStatus queries the running NetMuxor daemon via its Unix control socket.
func ClientStatus(ctx context.Context, socketPath string) ([]mux.NetworkStatus, error) {
	var statuses []mux.NetworkStatus
	if err := doJSON(ctx, socketPath, http.MethodGet, "/status", &statuses); err != nil {
		return nil, err
	}
	return statuses, nil
}

// ClientRoute asks the running daemon how it would route host.
func ClientRoute(ctx context.Context, socketPath, host string) (*mux.Decision, error) {
	var dec mux.Decision
	path := "/route?host=" + url.QueryEscape(host)
	if err := doJSON(ctx, socketPath, http.MethodGet, path, &dec); err != nil {
		return nil, err
	}
	return &dec, nil
}

// ClientReload asks the running daemon to re-read and apply its config.
func ClientReload(ctx context.Context, socketPath string) error {
	return doJSON(ctx, socketPath, http.MethodPost, "/reload", nil)
}
