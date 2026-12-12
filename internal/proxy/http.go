package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"netmuxor/internal/mux"
)

// HTTPHandler serves HTTP CONNECT, standard HTTP forward proxy requests, and GET /proxy.pac.
type HTTPHandler struct {
	router    *mux.Router
	pacHost   string
	transport *http.Transport
	errLog    func(string, ...any)
}

// NewHTTPHandler constructs an HTTPHandler routing via router and advertising pacHost in /proxy.pac.
func NewHTTPHandler(router *mux.Router, pacHost string, errLog func(string, ...any)) *HTTPHandler {
	if errLog == nil {
		errLog = func(string, ...any) {}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return router.Dial(ctx, network, addr)
		},
		// Never honour proxy env vars: this transport *is* the proxy,
		// and its dialer already routes per-network.
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &HTTPHandler{
		router:    router,
		pacHost:   pacHost,
		transport: tr,
		errLog:    errLog,
	}
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}

	if !r.URL.IsAbs() && r.Method == http.MethodGet && r.URL.Path == "/proxy.pac" {
		h.handlePAC(w, r)
		return
	}

	if !r.URL.IsAbs() {
		http.Error(w, "netmuxor HTTP proxy requires an absolute URL or CONNECT", http.StatusBadRequest)
		return
	}

	h.handleForward(w, r)
}

func (h *HTTPHandler) handlePAC(w http.ResponseWriter, r *http.Request) {
	addr := h.pacHost
	// Only trust the request Host when the configured address is not
	// directly usable (unspecified bind), and only if it parses as a
	// host:port — it is reflected into the PAC script.
	if host, _, err := net.SplitHostPort(addr); err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		if _, _, err := net.SplitHostPort(r.Host); err == nil {
			addr = r.Host
		}
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, h.router.GeneratePAC(addr))
}

func (h *HTTPHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	upstream, err := h.router.Dial(dialCtx, "tcp", target)
	if err != nil {
		h.errLog("http connect %s failed: %v", target, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Flush any buffered bytes already read by the HTTP server before relaying.
	if bufRW.Reader.Buffered() > 0 {
		buffered := make([]byte, bufRW.Reader.Buffered())
		n, _ := bufRW.Read(buffered)
		if n > 0 {
			if _, err := upstream.Write(buffered[:n]); err != nil {
				return
			}
		}
	}

	relayBidirectional(clientConn, upstream)
}

func (h *HTTPHandler) handleForward(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := h.transport.RoundTrip(outReq)
	if err != nil {
		h.errLog("http forward %s failed: %v", r.URL.String(), err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(hdr http.Header) {
	if connHdr := hdr.Get("Connection"); connHdr != "" {
		for _, field := range strings.Split(connHdr, ",") {
			if f := strings.TrimSpace(field); f != "" {
				hdr.Del(f)
			}
		}
	}
	for _, k := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		hdr.Del(k)
	}
}
