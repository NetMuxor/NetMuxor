package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"netmuxor/internal/config"
	"netmuxor/internal/mux"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func newTestRouter(t *testing.T, hs1Target, directTarget string) *mux.Router {
	t.Helper()
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
	}
	dialers := map[string]mux.Dialer{
		"hs1": mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, hs1Target)
		}),
	}
	r, err := mux.NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}
	if directTarget != "" {
		r.SetDirectDialer(mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, directTarget)
		}))
	}
	return r
}

func TestSOCKS5ConnectAndDial(t *testing.T) {
	hs1Echo := startEchoServer(t)
	directEcho := startEchoServer(t)
	router := newTestRouter(t, hs1Echo, directEcho)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	srv := NewSOCKS5Server(router, t.Logf)
	go func() { _ = srv.Serve(ctx, ln) }()

	// Routed to hs1
	conn, err := DialSOCKS5(ctx, ln.Addr().String(), "db.hs1.internal", 5432)
	if err != nil {
		t.Fatalf("DialSOCKS5 failed: %v", err)
	}
	defer conn.Close()

	msg := "hello-netmuxor\n"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != msg {
		t.Fatalf("echo mismatch: got %q, want %q", got, msg)
	}

	// Fallback to direct
	directConn, err := DialSOCKS5(ctx, ln.Addr().String(), "example.com", 443)
	if err != nil {
		t.Fatalf("DialSOCKS5 direct failed: %v", err)
	}
	defer directConn.Close()
	if _, err := io.WriteString(directConn, "ping\n"); err != nil {
		t.Fatal(err)
	}
	got2, err := bufio.NewReader(directConn).ReadString('\n')
	if err != nil || got2 != "ping\n" {
		t.Fatalf("direct echo mismatch: got %q, err %v", got2, err)
	}
}

func TestHTTPProxyConnectForwardAndPAC(t *testing.T) {
	echoAddr := startEchoServer(t)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
		{Name: "ts1", Domains: []string{"ts1.ts.net"}},
	}
	dialers := map[string]mux.Dialer{
		"hs1": mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, backendAddr)
		}),
		"ts1": mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoAddr)
		}),
	}
	router, err := mux.NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}

	proxySrv := httptest.NewServer(NewHTTPHandler(router, "127.0.0.1:1056", t.Logf))
	t.Cleanup(proxySrv.Close)

	// 1. Test /proxy.pac
	pacResp, err := http.Get(proxySrv.URL + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac failed: %v", err)
	}
	pacBody, _ := io.ReadAll(pacResp.Body)
	pacResp.Body.Close()
	if pacResp.StatusCode != http.StatusOK {
		t.Fatalf("PAC status = %d", pacResp.StatusCode)
	}
	if !strings.Contains(string(pacBody), "hs1.internal") || !strings.Contains(string(pacBody), "ts1.ts.net") {
		t.Fatalf("unexpected PAC body:\n%s", string(pacBody))
	}

	// 2. Test HTTP forward proxy
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	fwdResp, err := client.Get("http://api.hs1.internal/healthz")
	if err != nil {
		t.Fatalf("HTTP forward failed: %v", err)
	}
	fwdBody, _ := io.ReadAll(fwdResp.Body)
	fwdResp.Body.Close()
	if string(fwdBody) != "ok:/healthz" {
		t.Fatalf("forward body = %q, want %q", string(fwdBody), "ok:/healthz")
	}

	// 3. Test HTTP CONNECT tunnel
	proxyHostPort := strings.TrimPrefix(proxySrv.URL, "http://")
	rawConn, err := net.Dial("tcp", proxyHostPort)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()

	_, _ = io.WriteString(rawConn, "CONNECT box.ts1.ts.net:9000 HTTP/1.1\r\nHost: box.ts1.ts.net:9000\r\n\r\n")
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT failed: line=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	_, _ = io.WriteString(rawConn, "tunnel-test\n")
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != "tunnel-test\n" {
		t.Fatalf("CONNECT echo = %q, err=%v", echoed, err)
	}

	// Sanity check port parsing in DialSOCKS5 with numeric string
	_, portStr, _ := net.SplitHostPort(echoAddr)
	portNum, _ := strconv.Atoi(portStr)
	if portNum <= 0 {
		t.Fatalf("unexpected port %d", portNum)
	}
}
