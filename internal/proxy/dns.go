package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netmuxor/internal/config"
	"netmuxor/internal/mux"
)

// DNS mux: a local resolver that answers from the same route table as
// the proxies. Exact discovered hosts are synthesized from known peer
// IPs; suffix matches are forwarded to that network's MagicDNS
// resolver (100.100.100.100:53) through the network itself; unmatched
// names go to the configured upstream when fallback=direct and are
// REFUSED when fallback=reject, so tailnet names never leak upstream
// and public names never leak into a tailnet.
//
// The wire format is hand-rolled on purpose: the mux only needs to
// parse the header + question, synthesize A/AAAA answers, and pass
// forwarded responses through byte-for-byte (which preserves name
// compression and EDNS exactly). No DNS library dependency.

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
	dnsTypeOPT  = 41
	dnsClassIN  = 1

	dnsRcodeNoError  = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeRefused  = 5
	dnsRcodeNotImp   = 4

	// magicDNSAddr is the Tailscale/Headscale MagicDNS service
	// address, reachable inside every tsnet node.
	magicDNSAddr = "100.100.100.100:53"

	synthTTL = 60

	dnsCacheMaxEntries = 1024
	dnsCacheMinTTL     = 5 * time.Second
	dnsCacheMaxTTL     = 300 * time.Second
)

// dnsExchangeTimeout bounds one forwarded query (dial + write + read).
// Atomic so tests can shrink it without racing server goroutines.
var dnsExchangeTimeoutNanos atomic.Int64

func init() {
	dnsExchangeTimeoutNanos.Store(int64(5 * time.Second))
}

func dnsExchangeTimeout() time.Duration {
	return time.Duration(dnsExchangeTimeoutNanos.Load())
}

type dnsQuestion struct {
	id       uint16
	flags    uint16
	name     string // normalized: lowercase, no trailing dot
	qtype    uint16
	qclass   uint16
	raw      []byte // exact question section bytes from the query
	hasOPT   bool
	ednsSize int // advertised UDP payload size, 0 if no OPT
}

// parseDNSQuery parses the header and single question of a query.
// Anything malformed returns an error and the packet is dropped.
func parseDNSQuery(msg []byte) (*dnsQuestion, error) {
	if len(msg) < 12 {
		return nil, errors.New("short DNS message")
	}
	q := &dnsQuestion{
		id:    binary.BigEndian.Uint16(msg[0:2]),
		flags: binary.BigEndian.Uint16(msg[2:4]),
	}
	if q.flags&0x8000 != 0 {
		return nil, errors.New("DNS response sent to resolver")
	}
	qd := binary.BigEndian.Uint16(msg[4:6])
	an := binary.BigEndian.Uint16(msg[6:8])
	ar := binary.BigEndian.Uint16(msg[10:12])
	if qd != 1 || an != 0 {
		return nil, fmt.Errorf("unsupported section counts qd=%d an=%d", qd, an)
	}
	name, off, err := parseDNSName(msg, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(msg) {
		return nil, errors.New("truncated DNS question")
	}
	q.name = config.NormalizeDomain(name)
	q.qtype = binary.BigEndian.Uint16(msg[off : off+2])
	q.qclass = binary.BigEndian.Uint16(msg[off+2 : off+4])
	q.raw = append([]byte(nil), msg[12:off+4]...)

	// Scan the additional section for an EDNS0 OPT record so
	// synthesized/error answers can echo one and so we know the
	// client's advertised UDP size. Other records are ignored.
	pos := off + 4
	// Skip any authority records (queries shouldn't have them, but be
	// liberal in what we accept).
	ns := binary.BigEndian.Uint16(msg[8:10])
	for i := 0; i < int(ns) && pos < len(msg); i++ {
		pos, err = skipDNSRecord(msg, pos)
		if err != nil {
			return q, nil // question is fine; ignore the rest
		}
	}
	for i := 0; i < int(ar) && pos < len(msg); i++ {
		start := pos
		_, next, err := parseDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		class := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		if typ == dnsTypeOPT && start == pos {
			q.hasOPT = true
			q.ednsSize = int(class)
		}
		pos = next + 10 + rdlen
	}
	return q, nil
}

// parseDNSName reads a (possibly compressed) name at off, returning
// the dotted name and the offset just past it in the original message.
func parseDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("DNS name out of bounds")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if next < 0 {
				next = off
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if next < 0 {
				next = off + 2
			}
			off = ptr
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("DNS compression pointer loop")
			}
		case l&0xC0 == 0:
			if off+1+l > len(msg) {
				return "", 0, errors.New("truncated DNS label")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		default:
			return "", 0, fmt.Errorf("invalid DNS label type 0x%02x", l)
		}
	}
}

func skipDNSRecord(msg []byte, off int) (int, error) {
	_, next, err := parseDNSName(msg, off)
	if err != nil {
		return 0, err
	}
	if next+10 > len(msg) {
		return 0, errors.New("truncated DNS record")
	}
	rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
	end := next + 10 + rdlen
	if end > len(msg) {
		return 0, errors.New("truncated DNS rdata")
	}
	return end, nil
}

// buildDNSResponse assembles a response header + echoed question +
// answer RRs (already wire-encoded) + a minimal OPT echo if the query
// carried one.
func buildDNSResponse(q *dnsQuestion, rcode uint16, authoritative bool, answers [][]byte) []byte {
	flags := uint16(0x8000) | (q.flags & 0x7800) | (q.flags & 0x0100) | 0x0080 | rcode // QR, opcode, RD, RA
	if authoritative {
		flags |= 0x0400 // AA
	}
	ar := 0
	if q.hasOPT {
		ar = 1
	}
	out := make([]byte, 0, 12+len(q.raw)+64)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], q.id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(ar))
	out = append(out, hdr[:]...)
	out = append(out, q.raw...)
	for _, ans := range answers {
		out = append(out, ans...)
	}
	if q.hasOPT {
		// Root name, OPT, advertised size 1232, TTL 0, no options.
		out = append(out, 0, 0, dnsTypeOPT, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)
	}
	return out
}

func synthAnswer(qtype uint16, ip netip.Addr) []byte {
	var rdata []byte
	if qtype == dnsTypeA {
		b := ip.As4()
		rdata = b[:]
	} else {
		b := ip.As16()
		rdata = b[:]
	}
	out := make([]byte, 0, 12+len(rdata))
	out = append(out, 0xC0, 0x0C) // name = pointer to question
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], qtype)
	binary.BigEndian.PutUint16(fixed[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(fixed[4:8], synthTTL)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	out = append(out, fixed[:]...)
	out = append(out, rdata...)
	return out
}

// minAnswerTTL extracts the smallest TTL among answer RRs, for cache
// lifetime. ok is false when the message can't be walked.
func minAnswerTTL(msg []byte) (uint32, bool) {
	if len(msg) < 12 {
		return 0, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	pos := 12
	var err error
	for i := 0; i < qd; i++ {
		_, pos, err = parseDNSName(msg, pos)
		if err != nil || pos+4 > len(msg) {
			return 0, false
		}
		pos += 4
	}
	var minTTL uint32
	for i := 0; i < an; i++ {
		_, next, err := parseDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			return 0, false
		}
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		if i == 0 || ttl < minTTL {
			minTTL = ttl
		}
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		pos = next + 10 + rdlen
		if pos > len(msg) {
			return 0, false
		}
	}
	if an == 0 {
		return 0, false
	}
	return minTTL, true
}

type dnsCacheEntry struct {
	resp       []byte
	expires    time.Time
	generation uint64
}

// DNSServer is the DNS mux. It holds the live router, so reloads and
// discovery refreshes apply without restarting the listeners.
type DNSServer struct {
	router   *mux.Router
	upstream string // host:port for fallback=direct forwarding
	errLog   func(string, ...any)
	// dialUpstream dials the fallback resolver; overridable in tests.
	dialUpstream func(ctx context.Context, network, addr string) (net.Conn, error)

	mu    sync.Mutex
	cache map[string]dnsCacheEntry
	now   func() time.Time
}

// NewDNSServer creates a DNS mux forwarding unmatched names to
// upstream (host:port) when the router fallback is direct.
func NewDNSServer(router *mux.Router, upstream string, errLog func(string, ...any)) *DNSServer {
	if errLog == nil {
		errLog = func(string, ...any) {}
	}
	return &DNSServer{
		router:   router,
		upstream: upstream,
		errLog:   errLog,
		cache:    make(map[string]dnsCacheEntry),
		now:      time.Now,
	}
}

// ServeUDP answers queries on conn until ctx is cancelled or conn is
// closed.
func (s *DNSServer) ServeUDP(ctx context.Context, conn *net.UDPConn) error {
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.HandleQuery(ctx, msg, false); resp != nil {
				_, _ = conn.WriteToUDP(resp, client)
			}
		}()
	}
}

// ServeTCP answers length-prefixed queries on ln (for truncated or
// large answers) until ctx is cancelled or ln is closed.
func (s *DNSServer) ServeTCP(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serveTCPConn(ctx, conn)
	}
}

func (s *DNSServer) serveTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(lenBuf[:]))
		if size == 0 {
			return
		}
		msg := make([]byte, size)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		resp := s.HandleQuery(ctx, msg, true)
		if resp == nil {
			continue
		}
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(append(out[:], resp...)); err != nil {
			return
		}
	}
}

// HandleQuery processes one wire-format query and returns the
// response, or nil to drop the packet. viaTCP records the client
// transport (affects truncation handling on forwarded answers).
func (s *DNSServer) HandleQuery(ctx context.Context, msg []byte, viaTCP bool) []byte {
	q, err := parseDNSQuery(msg)
	if err != nil {
		s.errLog("dns: dropping malformed query: %v", err)
		return nil
	}
	if opcode := (q.flags >> 11) & 0xF; opcode != 0 {
		return buildDNSResponse(q, dnsRcodeNotImp, false, nil)
	}
	if q.qclass != dnsClassIN {
		return buildDNSResponse(q, dnsRcodeRefused, false, nil)
	}
	if q.name == "" {
		return buildDNSResponse(q, dnsRcodeRefused, false, nil)
	}

	if resp := s.cacheGet(q); resp != nil {
		return resp
	}

	// Exact known host: synthesize from discovered IPs. This works
	// even with MagicDNS disabled on that net, and other qtypes get
	// NODATA rather than leaking the name upstream.
	if ips, network, known := s.router.LookupHostIPs(q.name); known {
		var answers [][]byte
		for _, ip := range ips {
			switch {
			case q.qtype == dnsTypeA && ip.Is4():
				answers = append(answers, synthAnswer(q.qtype, ip))
			case q.qtype == dnsTypeAAAA && ip.Is6():
				answers = append(answers, synthAnswer(q.qtype, ip))
			}
		}
		resp := buildDNSResponse(q, dnsRcodeNoError, true, answers)
		s.cachePut(q, resp, synthTTL)
		_ = network
		return resp
	}

	dec := s.router.Explain(q.name)
	if len(dec.Candidates) > 0 {
		// Suffix (or exact-host-without-IPs) match: forward to that
		// network's MagicDNS resolver, health-aware with failover.
		resp, err := s.forward(ctx, q, msg, viaTCP, func(fctx context.Context, network string) (net.Conn, error) {
			conn, _, err := s.router.DialVia(fctx, q.name, network, magicDNSAddr)
			return conn, err
		})
		if err != nil {
			s.errLog("dns: forward %s via %s failed: %v", q.name, dec.Network, err)
			return buildDNSResponse(q, dnsRcodeServFail, false, nil)
		}
		s.maybeCacheForwarded(q, resp)
		return resp
	}

	if s.router.Fallback() == config.FallbackReject {
		// Never leak unmatched names to an upstream resolver.
		return buildDNSResponse(q, dnsRcodeRefused, false, nil)
	}
	resp, err := s.forward(ctx, q, msg, viaTCP, func(fctx context.Context, network string) (net.Conn, error) {
		if s.dialUpstream != nil {
			return s.dialUpstream(fctx, network, s.upstream)
		}
		var d net.Dialer
		return d.DialContext(fctx, network, s.upstream)
	})
	if err != nil {
		s.errLog("dns: forward %s to upstream %s failed: %v", q.name, s.upstream, err)
		return buildDNSResponse(q, dnsRcodeServFail, false, nil)
	}
	s.maybeCacheForwarded(q, resp)
	return resp
}

// forward exchanges the raw query with a resolver reached via dial.
// UDP first; a truncated (TC) answer is refetched over TCP when the
// client can receive it (TCP client or EDNS-advertised size),
// otherwise the truncated answer is returned so the client retries
// over TCP itself.
func (s *DNSServer) forward(ctx context.Context, q *dnsQuestion, msg []byte, viaTCP bool, dial func(context.Context, string) (net.Conn, error)) ([]byte, error) {
	transport := "udp"
	if viaTCP {
		transport = "tcp"
	}
	resp, err := s.exchange(ctx, dial, transport, msg)
	if err != nil {
		return nil, err
	}
	if transport == "udp" && len(resp) >= 4 && resp[2]&0x02 != 0 {
		// TC bit set.
		if q.hasOPT && q.ednsSize >= 512 {
			if tcpResp, err := s.exchange(ctx, dial, "tcp", msg); err == nil {
				return tcpResp, nil
			}
		}
	}
	return resp, nil
}

func (s *DNSServer) exchange(ctx context.Context, dial func(context.Context, string) (net.Conn, error), transport string, msg []byte) ([]byte, error) {
	ectx, cancel := context.WithTimeout(ctx, dnsExchangeTimeout())
	defer cancel()
	conn, err := dial(ectx, transport)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := s.now().Add(dnsExchangeTimeout())
	_ = conn.SetDeadline(deadline)

	if transport == "tcp" {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(msg)))
		if _, err := conn.Write(append(lenBuf[:], msg...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	// Connected UDP: read until the matching ID arrives (a stray
	// datagram shouldn't poison the answer).
	wantID := binary.BigEndian.Uint16(msg[0:2])
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf[0:2]) == wantID {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func (s *DNSServer) cacheKey(q *dnsQuestion) string {
	return fmt.Sprintf("%s|%d", q.name, q.qtype)
}

func (s *DNSServer) cacheGet(q *dnsQuestion) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[s.cacheKey(q)]
	if !ok {
		return nil
	}
	// Route table changed since this was cached (reload, discovery,
	// health): never serve an answer from a stale route.
	if entry.generation != s.router.Generation() || s.now().After(entry.expires) {
		delete(s.cache, s.cacheKey(q))
		return nil
	}
	resp := append([]byte(nil), entry.resp...)
	// Patch ID and echo this querier's exact question bytes (case).
	binary.BigEndian.PutUint16(resp[0:2], q.id)
	if len(resp) >= 12+len(q.raw) {
		copy(resp[12:12+len(q.raw)], q.raw)
	}
	return resp
}

func (s *DNSServer) cachePut(q *dnsQuestion, resp []byte, ttlSeconds uint32) {
	lifetime := time.Duration(ttlSeconds) * time.Second
	if lifetime < dnsCacheMinTTL {
		lifetime = dnsCacheMinTTL
	}
	if lifetime > dnsCacheMaxTTL {
		lifetime = dnsCacheMaxTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= dnsCacheMaxEntries {
		// Simple bound: drop everything rather than tracking LRU.
		s.cache = make(map[string]dnsCacheEntry)
	}
	s.cache[s.cacheKey(q)] = dnsCacheEntry{
		resp:       append([]byte(nil), resp...),
		expires:    s.now().Add(lifetime),
		generation: s.router.Generation(),
	}
}

// maybeCacheForwarded caches NOERROR forwarded answers with answers,
// honoring the smallest answer TTL (capped in cachePut).
func (s *DNSServer) maybeCacheForwarded(q *dnsQuestion, resp []byte) {
	if len(resp) < 12 || resp[3]&0x0F != dnsRcodeNoError {
		return
	}
	if ttl, ok := minAnswerTTL(resp); ok && ttl > 0 {
		s.cachePut(q, resp, ttl)
	}
}
