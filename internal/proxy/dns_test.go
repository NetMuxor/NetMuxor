package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"netmuxor/internal/config"
	"netmuxor/internal/mux"
)

// requireUDP skips when the sandbox forbids UDP sendto from an
// unconnected socket (EPERM, observed in the agent sandbox; the
// DNS/SOCKS relay servers reply that way). CI runners allow
// UDP, so coverage there is unaffected; the skip is EPERM-specific so
// a genuinely broken UDP stack still fails.
func requireUDP(t *testing.T) {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	client, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Probe the exact operation the servers use: sendto from an
	// unconnected socket. (Connected-socket Write is allowed in the
	// sandbox; sendto is not.)
	if _, err := srv.WriteToUDP([]byte("probe"), client.LocalAddr().(*net.UDPAddr)); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("UDP sendmsg forbidden in this sandbox: %v", err)
		}
		t.Fatal(err)
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16, edns bool) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(out[4:6], 1)
	ar := uint16(0)
	if edns {
		ar = 1
	}
	binary.BigEndian.PutUint16(out[10:12], ar)
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	out = append(out, tail[:]...)
	if edns {
		out = append(out, 0, 0, dnsTypeOPT, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)
	}
	return out
}

// cannedDNSResponse builds a NOERROR response with one A answer,
// echoing the query's ID and question, name as compression pointer.
func cannedDNSResponse(query []byte, ip string, ttl uint32) []byte {
	q, err := parseDNSQuery(query)
	if err != nil {
		panic(err)
	}
	return buildDNSResponse(q, dnsRcodeNoError, false, [][]byte{
		synthAnswerTTL(dnsTypeA, netip.MustParseAddr(ip), ttl),
	})
}

func synthAnswerTTL(qtype uint16, ip netip.Addr, ttl uint32) []byte {
	ans := synthAnswer(qtype, ip)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	return ans
}

type dnsRespInfo struct {
	rcode   uint16
	answers []netip.Addr
	ancount int
	tc      bool
}

func parseDNSResp(t *testing.T, msg []byte) dnsRespInfo {
	t.Helper()
	if len(msg) < 12 {
		t.Fatalf("short response %d bytes", len(msg))
	}
	info := dnsRespInfo{
		rcode:   binary.BigEndian.Uint16(msg[2:4]) & 0xF,
		ancount: int(binary.BigEndian.Uint16(msg[6:8])),
		tc:      msg[2]&0x02 != 0,
	}
	pos := 12
	_, pos, err := parseDNSName(msg, pos)
	if err != nil {
		t.Fatal(err)
	}
	pos += 4
	for i := 0; i < info.ancount; i++ {
		_, next, err := parseDNSName(msg, pos)
		if err != nil {
			t.Fatal(err)
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := msg[next+10 : next+10+rdlen]
		if typ == dnsTypeA || typ == dnsTypeAAAA {
			ip, ok := netip.AddrFromSlice(rdata)
			if !ok {
				t.Fatalf("bad rdata %v", rdata)
			}
			info.answers = append(info.answers, ip.Unmap())
		}
		pos = next + 10 + rdlen
	}
	return info
}

// fakeMagicDNS is a dialer that records dials and answers DNS queries
// with a canned A record.
type fakeMagicDNS struct {
	mu     sync.Mutex
	dials  []string // "network addr"
	answer string
	fail   bool
}

func (f *fakeMagicDNS) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, network+" "+addr)
	f.mu.Unlock()
	if f.fail {
		return nil, fmt.Errorf("fake dial failure")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buf := make([]byte, 65535)
		if network == "tcp" {
			var lenBuf [2]byte
			if _, err := readFull(server, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if _, err := readFull(server, buf[:n]); err != nil {
				return
			}
			resp := cannedDNSResponse(buf[:n], f.answer, 120)
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
			_, _ = server.Write(append(lenBuf[:], resp...))
			return
		}
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		_, _ = server.Write(cannedDNSResponse(buf[:n], f.answer, 120))
	}()
	return client, nil
}

func readFull(c net.Conn, buf []byte) (int, error) {
	got := 0
	for got < len(buf) {
		n, err := c.Read(buf[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func (f *fakeMagicDNS) dialList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dials...)
}

func dnsTestRouter(t *testing.T, fake *fakeMagicDNS, fallback string, health map[string]mux.NetworkHealth) *mux.Router {
	t.Helper()
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
	}
	r, err := mux.NewRouter(networks, map[string]mux.Dialer{"hs1": fake}, fallback)
	if err != nil {
		t.Fatal(err)
	}
	discovered := map[string]mux.DiscoveredRoutes{
		"hs1": {
			Domains: []string{"tail1234.ts.net"},
			Hosts:   []string{"box.tail1234.ts.net", "box"},
			HostIPs: map[string][]netip.Addr{
				"box.tail1234.ts.net": {netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("fd7a:115c:a1e0::5")},
				"box":                 {netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("fd7a:115c:a1e0::5")},
			},
		},
	}
	if err := r.Update(networks, map[string]mux.Dialer{"hs1": fake}, discovered, health, fallback); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDNSSynthesizedAnswers(t *testing.T) {
	fake := &fakeMagicDNS{answer: "10.0.0.1"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "127.0.0.1:9", t.Logf)
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"box.tail1234.ts.net", dnsTypeA, "100.64.0.5"},
		{"box", dnsTypeA, "100.64.0.5"},
		{"BOX.TAIL1234.TS.NET", dnsTypeAAAA, "fd7a:115c:a1e0::5"},
	} {
		resp := srv.HandleQuery(ctx, buildDNSQuery(0x1234, tc.name, tc.qtype, false), false)
		if resp == nil {
			t.Fatalf("%s: nil response", tc.name)
		}
		if id := binary.BigEndian.Uint16(resp[0:2]); id != 0x1234 {
			t.Errorf("%s: id %x, want 1234", tc.name, id)
		}
		info := parseDNSResp(t, resp)
		if info.rcode != 0 || len(info.answers) != 1 || info.answers[0].String() != tc.want {
			t.Errorf("%s qtype %d: %+v, want [%s]", tc.name, tc.qtype, info, tc.want)
		}
	}
	if dials := fake.dialList(); len(dials) != 0 {
		t.Errorf("synthesized answers must not dial, got %v", dials)
	}

	// NODATA for other qtypes on a known host — never leak upstream.
	resp := srv.HandleQuery(ctx, buildDNSQuery(7, "box.tail1234.ts.net", 16 /* TXT */, false), false)
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || info.ancount != 0 {
		t.Errorf("TXT on known host: %+v, want NOERROR/NODATA", info)
	}
}

func TestDNSSuffixForwardToMagicDNS(t *testing.T) {
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "127.0.0.1:9", t.Logf)

	resp := srv.HandleQuery(context.Background(), buildDNSQuery(42, "db.hs1.internal", dnsTypeA, false), false)
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || len(info.answers) != 1 || info.answers[0].String() != "100.64.0.9" {
		t.Fatalf("forwarded answer: %+v", info)
	}
	dials := fake.dialList()
	if len(dials) != 1 || dials[0] != "udp 100.100.100.100:53" {
		t.Errorf("dials = %v, want [udp 100.100.100.100:53]", dials)
	}
}

func TestDNSAllNetsDownServFail(t *testing.T) {
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	health := map[string]mux.NetworkHealth{"hs1": {State: "NeedsLogin", AuthURL: "https://example.com/auth"}}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, health), "127.0.0.1:9", t.Logf)

	resp := srv.HandleQuery(context.Background(), buildDNSQuery(1, "db.hs1.internal", dnsTypeA, false), false)
	if info := parseDNSResp(t, resp); info.rcode != dnsRcodeServFail {
		t.Errorf("rcode = %d, want SERVFAIL", info.rcode)
	}
	if dials := fake.dialList(); len(dials) != 0 {
		t.Errorf("down net must not be dialed, got %v", dials)
	}
	// But synthesized answers still work from last-known IPs.
	resp = srv.HandleQuery(context.Background(), buildDNSQuery(2, "box", dnsTypeA, false), false)
	if info := parseDNSResp(t, resp); info.rcode != 0 || len(info.answers) != 1 {
		t.Errorf("synthesized while down: %+v", info)
	}
}

func startFakeUpstream(t *testing.T, answer string) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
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
			_, _ = conn.WriteToUDP(cannedDNSResponse(buf[:n], answer, 300), client)
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNSFallbackDirectAndReject(t *testing.T) {
	requireUDP(t)
	upstream := startFakeUpstream(t, "93.184.216.34")
	fake := &fakeMagicDNS{answer: "100.64.0.9"}

	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), upstream, t.Logf)
	resp := srv.HandleQuery(context.Background(), buildDNSQuery(3, "example.com", dnsTypeA, false), false)
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || len(info.answers) != 1 || info.answers[0].String() != "93.184.216.34" {
		t.Errorf("direct fallback: %+v", info)
	}

	srvReject := NewDNSServer(dnsTestRouter(t, fake, config.FallbackReject, nil), upstream, t.Logf)
	resp = srvReject.HandleQuery(context.Background(), buildDNSQuery(4, "example.com", dnsTypeA, false), false)
	if info := parseDNSResp(t, resp); info.rcode != dnsRcodeRefused {
		t.Errorf("reject fallback rcode = %d, want REFUSED", info.rcode)
	}
}

func TestDNSMalformedDropped(t *testing.T) {
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "127.0.0.1:9", t.Logf)
	for _, msg := range [][]byte{
		{},
		{0x00, 0x01, 0x02},
		buildDNSQuery(1, "example.com", dnsTypeA, false)[:14], // truncated question
	} {
		if resp := srv.HandleQuery(context.Background(), msg, false); resp != nil {
			t.Errorf("malformed %x: got response %x, want drop", msg, resp)
		}
	}
	// Non-QUERY opcode -> NOTIMP.
	q := buildDNSQuery(9, "example.com", dnsTypeA, false)
	q[2] |= 0x08 // opcode 1
	resp := srv.HandleQuery(context.Background(), q, false)
	if info := parseDNSResp(t, resp); info.rcode != dnsRcodeNotImp {
		t.Errorf("opcode rcode = %d, want NOTIMP", info.rcode)
	}
}

func TestDNSCacheHitExpiryAndInvalidation(t *testing.T) {
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	router := dnsTestRouter(t, fake, config.FallbackDirect, nil)
	srv := NewDNSServer(router, "127.0.0.1:9", t.Logf)
	now := time.Now()
	srv.now = func() time.Time { return now }
	ctx := context.Background()

	q := buildDNSQuery(100, "db.hs1.internal", dnsTypeA, false)
	_ = srv.HandleQuery(ctx, q, false)
	_ = srv.HandleQuery(ctx, buildDNSQuery(101, "db.hs1.internal", dnsTypeA, false), false)
	if dials := fake.dialList(); len(dials) != 1 {
		t.Fatalf("second query should hit cache, dials = %v", dials)
	}

	// Expiry (forwarded TTL 120s).
	now = now.Add(121 * time.Second)
	_ = srv.HandleQuery(ctx, q, false)
	if dials := fake.dialList(); len(dials) != 2 {
		t.Fatalf("expired entry should re-forward, dials = %v", dials)
	}

	// Route-table change invalidates even unexpired entries.
	networks := []config.NetworkConfig{{Name: "hs1", Domains: []string{"hs1.internal", "other.internal"}}}
	if err := router.Update(networks, map[string]mux.Dialer{"hs1": fake}, nil, nil, config.FallbackDirect); err != nil {
		t.Fatal(err)
	}
	_ = srv.HandleQuery(ctx, q, false)
	if dials := fake.dialList(); len(dials) != 3 {
		t.Fatalf("generation change should invalidate cache, dials = %v", dials)
	}
}

func TestDNSTCPListener(t *testing.T) {
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "127.0.0.1:9", t.Logf)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.ServeTCP(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	query := buildDNSQuery(55, "box", dnsTypeA, false)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(append(lenBuf[:], query...)); err != nil {
		t.Fatal(err)
	}
	if _, err := readFull(conn, lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := readFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || len(info.answers) != 1 || info.answers[0].String() != "100.64.0.5" {
		t.Errorf("TCP answer: %+v", info)
	}
}

func TestDNSUDPListenerAndEDNS(t *testing.T) {
	requireUDP(t)
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "127.0.0.1:9", t.Logf)

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.ServeUDP(ctx, conn) }()

	client, err := net.DialUDP("udp", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(buildDNSQuery(77, "box", dnsTypeA, true)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp := buf[:n]
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || len(info.answers) != 1 {
		t.Fatalf("UDP answer: %+v", info)
	}
	if ar := binary.BigEndian.Uint16(resp[10:12]); ar != 1 {
		t.Errorf("EDNS query should get OPT echo, arcount = %d", ar)
	}
}

func TestDNSFallbackRejectNoUpstream(t *testing.T) {
	// REFUSED without touching any upstream (runs without UDP too).
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackReject, nil), "127.0.0.1:9", t.Logf)
	resp := srv.HandleQuery(context.Background(), buildDNSQuery(4, "example.com", dnsTypeA, false), false)
	if info := parseDNSResp(t, resp); info.rcode != dnsRcodeRefused {
		t.Errorf("rcode = %d, want REFUSED", info.rcode)
	}
}

func TestDNSFallbackDirectViaFakeUpstream(t *testing.T) {
	// Same logic as TestDNSFallbackDirectAndReject but through a
	// pipe, so it runs where real UDP sendto is forbidden.
	fake := &fakeMagicDNS{answer: "100.64.0.9"}
	srv := NewDNSServer(dnsTestRouter(t, fake, config.FallbackDirect, nil), "203.0.113.53:53", t.Logf)
	upstream := &fakeMagicDNS{answer: "93.184.216.34"}
	srv.dialUpstream = upstream.Dial
	resp := srv.HandleQuery(context.Background(), buildDNSQuery(3, "example.com", dnsTypeA, false), false)
	info := parseDNSResp(t, resp)
	if info.rcode != 0 || len(info.answers) != 1 || info.answers[0].String() != "93.184.216.34" {
		t.Errorf("direct fallback: %+v", info)
	}
	if dials := upstream.dialList(); len(dials) != 1 || dials[0] != "udp 203.0.113.53:53" {
		t.Errorf("upstream dials = %v", dials)
	}
}
