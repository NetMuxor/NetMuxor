package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"netmuxor/internal/config"
	"netmuxor/internal/mux"
)

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	// Dual-stack: the domain-destination test dials "localhost",
	// which resolves to ::1 first on many systems (CI included) —
	// an IPv4-only echo socket would never see those datagrams.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, client, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], client)
		}
	}()
	return &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: conn.LocalAddr().(*net.UDPAddr).Port,
	}
}

func startSOCKS5(t *testing.T, router *mux.Router) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := NewSOCKS5Server(router, t.Logf)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String()
}

// udpAssociate performs the SOCKS5 greeting + UDP ASSOCIATE handshake
// and returns the control conn and relay address.
func udpAssociate(t *testing.T, proxyAddr string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{socks5Version, 1, authNoAuth}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := readFull(conn, greet[:]); err != nil {
		t.Fatal(err)
	}
	// ASSOCIATE with DST 0.0.0.0:0
	if _, err := conn.Write([]byte{socks5Version, cmdUDPAssoc, 0, atypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var hdr [4]byte
	if _, err := readFull(conn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if hdr[1] != repSucceeded {
		t.Fatalf("associate reply code 0x%02x", hdr[1])
	}
	host, err := readSOCKS5Addr(conn, hdr[3])
	if err != nil {
		t.Fatal(err)
	}
	var portBuf [2]byte
	if _, err := readFull(conn, portBuf[:]); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, &net.UDPAddr{IP: net.ParseIP(host), Port: int(binary.BigEndian.Uint16(portBuf[:]))}
}

func socksUDPPacket(host string, port uint16, frag byte, payload string) []byte {
	out := []byte{0, 0, frag}
	out = append(out, encodeSOCKS5Addr(host)...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	return append(out, payload...)
}

func udpClient(t *testing.T, relay *net.UDPAddr) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func exchangeUDP(t *testing.T, conn *net.UDPConn, packet []byte) (string, uint16, string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read relay reply: %v", err)
	}
	host, port, payload, ok := parseSOCKS5UDPHeader(buf[:n])
	if !ok {
		t.Fatalf("bad reply header %x", buf[:n])
	}
	return host, port, string(payload)
}

func TestSOCKS5UDPAssociateDirect(t *testing.T) {
	requireUDP(t)
	echo := startUDPEcho(t)
	router := newTestRouter(t, "127.0.0.1:1", "")
	proxyAddr := startSOCKS5(t, router)

	ctrl, relay := udpAssociate(t, proxyAddr)
	defer ctrl.Close()
	client := udpClient(t, relay)

	// IP destination, fallback direct.
	host, port, payload := exchangeUDP(t, client,
		socksUDPPacket("127.0.0.1", uint16(echo.Port), 0, "hello-udp"))
	if payload != "hello-udp" || host != "127.0.0.1" || int(port) != echo.Port {
		t.Errorf("reply %s:%d %q", host, port, payload)
	}

	// Domain destination (localhost resolves in the direct dialer).
	_, _, payload = exchangeUDP(t, client,
		socksUDPPacket("localhost", uint16(echo.Port), 0, "domain-udp"))
	if payload != "domain-udp" {
		t.Errorf("domain reply %q", payload)
	}

	// Second datagram on the same session.
	_, _, payload = exchangeUDP(t, client,
		socksUDPPacket("127.0.0.1", uint16(echo.Port), 0, "again"))
	if payload != "again" {
		t.Errorf("second reply %q", payload)
	}
}

func TestSOCKS5UDPAssociateViaNetwork(t *testing.T) {
	requireUDP(t)
	echo := startUDPEcho(t)
	var mu sync.Mutex
	var dialed []string
	networks := []config.NetworkConfig{{Name: "hs1", Domains: []string{"hs1.internal"}}}
	dialers := map[string]mux.Dialer{
		"hs1": mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, network+" "+addr)
			mu.Unlock()
			var d net.Dialer
			// Fake net: deliver to the local echo server, but the
			// router must pass the unresolved hostname through.
			return d.DialContext(ctx, network, echo.String())
		}),
	}
	router, err := mux.NewRouter(networks, dialers, config.FallbackReject)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := startSOCKS5(t, router)
	ctrl, relay := udpAssociate(t, proxyAddr)
	defer ctrl.Close()
	client := udpClient(t, relay)

	host, _, payload := exchangeUDP(t, client,
		socksUDPPacket("db.hs1.internal", 9999, 0, "via-net"))
	if payload != "via-net" || host != "db.hs1.internal" {
		t.Errorf("reply %s %q", host, payload)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 1 || dialed[0] != "udp db.hs1.internal:9999" {
		t.Errorf("dialed = %v, want unresolved hostname via udp", dialed)
	}
}

func TestSOCKS5UDPFragmentAndRejectDropped(t *testing.T) {
	requireUDP(t)
	echo := startUDPEcho(t)
	networks := []config.NetworkConfig{{Name: "hs1", Domains: []string{"hs1.internal"}}}
	dialers := map[string]mux.Dialer{
		"hs1": mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echo.String())
		}),
	}
	router, err := mux.NewRouter(networks, dialers, config.FallbackReject)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := startSOCKS5(t, router)
	ctrl, relay := udpAssociate(t, proxyAddr)
	defer ctrl.Close()
	client := udpClient(t, relay)

	expectDrop := func(packet []byte, what string) {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		if _, err := client.Read(buf); err == nil {
			t.Errorf("%s: expected drop, got reply", what)
		}
	}
	expectDrop(socksUDPPacket("db.hs1.internal", 9999, 1, "frag"), "FRAG != 0")
	expectDrop(socksUDPPacket("example.com", uint16(echo.Port), 0, "nope"), "fallback=reject")

	// Association still works after drops.
	_, _, payload := exchangeUDP(t, client, socksUDPPacket("db.hs1.internal", 9999, 0, "ok"))
	if payload != "ok" {
		t.Errorf("post-drop reply %q", payload)
	}
}

func TestSOCKS5UDPTeardownOnTCPClose(t *testing.T) {
	requireUDP(t)
	echo := startUDPEcho(t)
	router := newTestRouter(t, "127.0.0.1:1", "")
	proxyAddr := startSOCKS5(t, router)
	ctrl, relay := udpAssociate(t, proxyAddr)
	client := udpClient(t, relay)

	_, _, payload := exchangeUDP(t, client,
		socksUDPPacket("127.0.0.1", uint16(echo.Port), 0, "before"))
	if payload != "before" {
		t.Fatalf("reply %q", payload)
	}

	_ = ctrl.Close()
	// Relay socket must go away: datagrams get no reply.
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = client.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = client.Write(socksUDPPacket("127.0.0.1", uint16(echo.Port), 0, "after"))
		buf := make([]byte, 4096)
		if _, err := client.Read(buf); err != nil {
			break // dropped: teardown worked
		}
		if time.Now().After(deadline) {
			t.Fatal("relay still answering after TCP control close")
		}
	}
}

func TestSOCKS5UDPIdleExpiry(t *testing.T) {
	requireUDP(t)
	old := udpIdleTimeoutNanos.Load()
	udpIdleTimeoutNanos.Store(int64(300 * time.Millisecond))
	defer udpIdleTimeoutNanos.Store(old)

	echo := startUDPEcho(t)
	// Count upstream dials via a wrapping direct dialer.
	var mu sync.Mutex
	dials := 0
	router := newTestRouter(t, "127.0.0.1:1", "")
	router.SetDirectDialer(mux.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}))
	proxyAddr := startSOCKS5(t, router)
	ctrl, relay := udpAssociate(t, proxyAddr)
	defer ctrl.Close()
	client := udpClient(t, relay)

	packet := socksUDPPacket("127.0.0.1", uint16(echo.Port), 0, "one")
	_, _, _ = exchangeUDP(t, client, packet)
	_, _, _ = exchangeUDP(t, client, packet)
	mu.Lock()
	if dials != 1 {
		t.Fatalf("same session should dial once, dials = %d", dials)
	}
	mu.Unlock()

	// After idle expiry the next datagram creates a fresh session.
	time.Sleep(700 * time.Millisecond)
	_, _, payload := exchangeUDP(t, client, packet)
	if payload != "one" {
		t.Fatalf("reply after expiry %q", payload)
	}
	mu.Lock()
	defer mu.Unlock()
	if dials != 2 {
		t.Errorf("expired session should re-dial, dials = %d", dials)
	}
}

// These run even where UDP sendmsg is forbidden (sandbox): header
// parsing and the ASSOCIATE handshake itself.
func TestParseSOCKS5UDPHeader(t *testing.T) {
	host, port, payload, ok := parseSOCKS5UDPHeader(socksUDPPacket("db.hs1.internal", 9999, 0, "data"))
	if !ok || host != "db.hs1.internal" || port != 9999 || string(payload) != "data" {
		t.Errorf("domain: %q %d %q %v", host, port, payload, ok)
	}
	host, port, _, ok = parseSOCKS5UDPHeader(socksUDPPacket("100.64.0.5", 53, 0, "x"))
	if !ok || host != "100.64.0.5" || port != 53 {
		t.Errorf("ipv4: %q %d %v", host, port, ok)
	}
	host, _, _, ok = parseSOCKS5UDPHeader(socksUDPPacket("fd7a:115c:a1e0::5", 53, 0, "x"))
	if !ok || host != "fd7a:115c:a1e0::5" {
		t.Errorf("ipv6: %q %v", host, ok)
	}
	if _, _, _, ok := parseSOCKS5UDPHeader(socksUDPPacket("db.hs1.internal", 9999, 1, "data")); ok {
		t.Error("FRAG != 0 must be rejected")
	}
	for _, bad := range [][]byte{{}, {0, 0, 0}, {0, 0, 0, atypDomain, 10, 'a'}} {
		if _, _, _, ok := parseSOCKS5UDPHeader(bad); ok {
			t.Errorf("malformed %x accepted", bad)
		}
	}
}

func TestSOCKS5UDPAssociateHandshake(t *testing.T) {
	router := newTestRouter(t, "127.0.0.1:1", "")
	proxyAddr := startSOCKS5(t, router)
	ctrl, relay := udpAssociate(t, proxyAddr)
	defer ctrl.Close()
	if relay.IP.String() != "127.0.0.1" || relay.Port == 0 {
		t.Errorf("bound relay addr = %v, want 127.0.0.1:<ephemeral>", relay)
	}
}

type fakeReplyWriter struct {
	mu      sync.Mutex
	packets [][]byte
}

func (f *fakeReplyWriter) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packets = append(f.packets, append([]byte(nil), b...))
	return len(b), nil
}

func TestRelayUDPRepliesAndIdleExpiry(t *testing.T) {
	old := udpIdleTimeoutNanos.Load()
	udpIdleTimeoutNanos.Store(int64(200 * time.Millisecond))
	defer udpIdleTimeoutNanos.Store(old)

	upstreamClient, upstreamServer := net.Pipe()
	defer upstreamServer.Close()
	header := []byte{0, 0, 0}
	header = append(header, encodeSOCKS5Addr("db.hs1.internal")...)
	header = append(header, 0x27, 0x0F) // port 9999
	sess := &udpSession{upstream: upstreamClient, header: header}
	sess.lastActivity.Store(time.Now().UnixNano())

	var mu sync.Mutex
	sessions := map[string]*udpSession{"k": sess}
	writer := &fakeReplyWriter{}
	srv := NewSOCKS5Server(nil, t.Logf)
	done := make(chan struct{})
	go func() {
		srv.relayUDPReplies(writer, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}, "k", sess, &mu, sessions)
		close(done)
	}()

	if _, err := upstreamServer.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		writer.mu.Lock()
		n := len(writer.packets)
		writer.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no reply relayed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	writer.mu.Lock()
	packet := writer.packets[0]
	writer.mu.Unlock()
	host, port, payload, ok := parseSOCKS5UDPHeader(packet)
	if !ok || host != "db.hs1.internal" || port != 9999 || string(payload) != "pong" {
		t.Errorf("relayed packet: %q %d %q %v", host, port, payload, ok)
	}

	// Idle expiry reaps the session.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session did not expire")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) != 0 {
		t.Errorf("sessions after expiry = %v", sessions)
	}
}
