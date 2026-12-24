package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"netmuxor/internal/mux"
)

const (
	socks5Version = 0x05
	authNoAuth    = 0x00
	authNoAccept  = 0xFF
	cmdConnect    = 0x01
	cmdUDPAssoc   = 0x03
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04

	repSucceeded           = 0x00
	repGeneralFailure      = 0x01
	repNotAllowed          = 0x02
	repHostUnreachable     = 0x04
	repConnectionRefused   = 0x05
	repCommandNotSupported = 0x07
	repAtypNotSupported    = 0x08
)

// handshakeTimeout bounds the SOCKS5 greeting/request exchange so a
// stalled client cannot hold a goroutine forever. Atomic so tests can
// shrink it without racing server goroutines.
var handshakeTimeoutNanos atomic.Int64

// relayGrace bounds how long the surviving direction of a relay may
// run after the other side EOFs, so half-closed connections cannot
// hang forever. Established idle flows are not timed out.
var relayGraceNanos atomic.Int64

// udpIdleTimeout bounds how long a UDP ASSOCIATE session (one
// client/destination pair) may sit idle before its upstream
// connection is torn down.
var udpIdleTimeoutNanos atomic.Int64

func init() {
	handshakeTimeoutNanos.Store(int64(10 * time.Second))
	relayGraceNanos.Store(int64(60 * time.Second))
	udpIdleTimeoutNanos.Store(int64(2 * time.Minute))
}

func handshakeTimeout() time.Duration { return time.Duration(handshakeTimeoutNanos.Load()) }
func relayGrace() time.Duration       { return time.Duration(relayGraceNanos.Load()) }
func udpIdleTimeout() time.Duration   { return time.Duration(udpIdleTimeoutNanos.Load()) }

// SOCKS5Server serves RFC 1928 SOCKS5 CONNECT and UDP ASSOCIATE
// requests via a mux.Router.
type SOCKS5Server struct {
	router *mux.Router
	errLog func(string, ...any)
}

// NewSOCKS5Server creates a SOCKS5Server using the given Router.
func NewSOCKS5Server(router *mux.Router, errLog func(string, ...any)) *SOCKS5Server {
	if errLog == nil {
		errLog = func(string, ...any) {}
	}
	return &SOCKS5Server{router: router, errLog: errLog}
}

// Serve accepts connections from ln until ln is closed or ctx is cancelled.
func (s *SOCKS5Server) Serve(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *SOCKS5Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout()))

	// 1. Greeting: VER | NMETHODS | METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	hasNoAuth := false
	for _, m := range methods {
		if m == authNoAuth {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{socks5Version, authNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, authNoAuth}); err != nil {
		return
	}

	// 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	if req[0] != socks5Version {
		return
	}
	if req[1] != cmdConnect && req[1] != cmdUDPAssoc {
		_ = writeSOCKS5Reply(conn, repCommandNotSupported)
		return
	}

	host, err := readSOCKS5Addr(conn, req[3])
	if err != nil {
		if errors.Is(err, errUnsupportedAtyp) {
			_ = writeSOCKS5Reply(conn, repAtypNotSupported)
		}
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	if req[1] == cmdUDPAssoc {
		// The request's DST is the client's expected UDP source
		// (often 0.0.0.0:0); the association lives as long as this
		// TCP control connection.
		s.handleUDPAssociate(ctx, conn)
		return
	}
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	upstream, err := s.router.Dial(dialCtx, "tcp", targetAddr)
	if err != nil {
		s.errLog("socks5 dial %s failed: %v", targetAddr, err)
		_ = writeSOCKS5Reply(conn, socks5ReplyForError(err))
		return
	}
	defer upstream.Close()

	if err := writeSOCKS5Reply(conn, repSucceeded); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	relayBidirectional(conn, upstream)
}

var errUnsupportedAtyp = errors.New("unsupported address type")

func readSOCKS5Addr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		var buf [4]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.IP(buf[:]).String(), nil
	case atypIPv6:
		var buf [16]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.IP(buf[:]).String(), nil
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", err
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", err
		}
		return string(domain), nil
	default:
		return "", errUnsupportedAtyp
	}
}

func writeSOCKS5Reply(w io.Writer, rep byte) error {
	// VER=5, REP=rep, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
	_, err := w.Write([]byte{socks5Version, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// encodeSOCKS5Addr renders host (IP literal or domain) in SOCKS5
// ATYP+ADDR form.
func encodeSOCKS5Addr(host string) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return append([]byte{atypIPv4}, ip4...)
		}
		return append([]byte{atypIPv6}, ip.To16()...)
	}
	out := make([]byte, 0, 2+len(host))
	out = append(out, atypDomain, byte(len(host)))
	return append(out, host...)
}

func writeSOCKS5ReplyAddr(w io.Writer, rep byte, host string, port uint16) error {
	out := []byte{socks5Version, rep, 0x00}
	out = append(out, encodeSOCKS5Addr(host)...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	_, err := w.Write(out)
	return err
}

// maxUDPSessions bounds concurrent (client, destination) sessions per
// association so one client cannot exhaust file descriptors.
const maxUDPSessions = 512

type udpSession struct {
	upstream net.Conn
	// header is the SOCKS UDP header prepended to replies: the
	// destination as the client named it (domain destinations are
	// never resolved locally when routed via a network, so the
	// resolved IP may not be known here).
	header       []byte
	lastActivity atomic.Int64 // unix nanos
}

// handleUDPAssociate serves one RFC 1928 UDP ASSOCIATE: it binds a
// UDP relay socket on the same host as the TCP listener, replies with
// its address, and relays datagrams — routed exactly like TCP
// CONNECT, health-aware failover and fallback included — until the
// TCP control connection closes.
func (s *SOCKS5Server) handleUDPAssociate(ctx context.Context, conn net.Conn) {
	localTCP, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		_ = writeSOCKS5Reply(conn, repGeneralFailure)
		return
	}
	remoteTCP, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		_ = writeSOCKS5Reply(conn, repGeneralFailure)
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localTCP.IP, Port: 0})
	if err != nil {
		s.errLog("socks5 udp associate bind: %v", err)
		_ = writeSOCKS5Reply(conn, repGeneralFailure)
		return
	}
	defer relay.Close()
	bound := relay.LocalAddr().(*net.UDPAddr)
	boundIP := bound.IP
	if boundIP.IsUnspecified() {
		boundIP = localTCP.IP
	}
	if err := writeSOCKS5ReplyAddr(conn, repSucceeded, boundIP.String(), uint16(bound.Port)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var mu sync.Mutex
	sessions := make(map[string]*udpSession)
	closeAll := func() {
		mu.Lock()
		defer mu.Unlock()
		for key, sess := range sessions {
			_ = sess.upstream.Close()
			delete(sessions, key)
		}
	}
	defer closeAll()

	// The association ends when the TCP control connection does.
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		cancel()
		_ = relay.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, client, err := relay.ReadFromUDP(buf)
		if err != nil {
			return // relay closed (TCP gone or ctx cancelled)
		}
		// Only the client that opened the association may use it.
		if !client.IP.Equal(remoteTCP.IP) {
			continue
		}
		host, port, payload, ok := parseSOCKS5UDPHeader(buf[:n])
		if !ok {
			continue // malformed or fragmented (FRAG != 0): drop
		}
		dest := net.JoinHostPort(host, strconv.Itoa(int(port)))
		key := client.String() + "|" + dest

		mu.Lock()
		sess := sessions[key]
		mu.Unlock()
		if sess == nil {
			mu.Lock()
			full := len(sessions) >= maxUDPSessions
			mu.Unlock()
			if full {
				s.errLog("socks5 udp: session limit reached, dropping datagram to %s", dest)
				continue
			}
			dialCtx, dialCancel := context.WithTimeout(assocCtx, 30*time.Second)
			upstream, err := s.router.Dial(dialCtx, "udp", dest)
			dialCancel()
			if err != nil {
				// No route (fallback=reject), network down, or dial
				// failure: UDP has no error reply, so drop + log.
				s.errLog("socks5 udp dial %s failed: %v", dest, err)
				continue
			}
			header := []byte{0, 0, 0} // RSV + FRAG
			header = append(header, encodeSOCKS5Addr(host)...)
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], port)
			header = append(header, portBuf[:]...)
			sess = &udpSession{upstream: upstream, header: header}
			sess.lastActivity.Store(time.Now().UnixNano())
			mu.Lock()
			if existing := sessions[key]; existing != nil {
				// Lost a race with a concurrent datagram; keep one.
				_ = upstream.Close()
				sess = existing
			} else {
				sessions[key] = sess
				go s.relayUDPReplies(relay, client, key, sess, &mu, sessions)
			}
			mu.Unlock()
		}
		sess.lastActivity.Store(time.Now().UnixNano())
		if _, err := sess.upstream.Write(payload); err != nil {
			s.errLog("socks5 udp write %s: %v", dest, err)
			mu.Lock()
			if sessions[key] == sess {
				delete(sessions, key)
			}
			mu.Unlock()
			_ = sess.upstream.Close()
		}
	}
}

// relayUDPReplies forwards upstream datagrams back to the client
// with the SOCKS UDP header, and reaps the session after the idle
// timeout.
// udpReplyWriter is the relay socket's reply path (interface so the
// session relay can be tested where unconnected UDP sendto is
// forbidden, e.g. the agent sandbox).
type udpReplyWriter interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
}

func (s *SOCKS5Server) relayUDPReplies(relay udpReplyWriter, client *net.UDPAddr, key string, sess *udpSession, mu *sync.Mutex, sessions map[string]*udpSession) {
	defer func() {
		mu.Lock()
		if sessions[key] == sess {
			delete(sessions, key)
		}
		mu.Unlock()
		_ = sess.upstream.Close()
	}()
	buf := make([]byte, 65535)
	for {
		idle := udpIdleTimeout()
		deadline := time.Unix(0, sess.lastActivity.Load()).Add(idle)
		_ = sess.upstream.SetReadDeadline(deadline)
		n, err := sess.upstream.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, sess.lastActivity.Load())) < idle {
					continue // client sent recently; keep waiting
				}
				return // idle expiry
			}
			return
		}
		sess.lastActivity.Store(time.Now().UnixNano())
		packet := make([]byte, 0, len(sess.header)+n)
		packet = append(packet, sess.header...)
		packet = append(packet, buf[:n]...)
		if _, err := relay.WriteToUDP(packet, client); err != nil {
			s.errLog("socks5 udp reply to %s failed: %v", client, err)
			return
		}
	}
}

// parseSOCKS5UDPHeader parses RSV(2) | FRAG | ATYP | DST.ADDR |
// DST.PORT | DATA. Fragmented datagrams (FRAG != 0) are rejected:
// reassembly is not implemented, per RFC 1928 servers may drop them.
func parseSOCKS5UDPHeader(packet []byte) (host string, port uint16, payload []byte, ok bool) {
	if len(packet) < 4 {
		return "", 0, nil, false
	}
	if packet[2] != 0 {
		return "", 0, nil, false // FRAG
	}
	r := bytes.NewReader(packet[4:])
	host, err := readSOCKS5Addr(r, packet[3])
	if err != nil {
		return "", 0, nil, false
	}
	rest, err := io.ReadAll(r)
	if err != nil || len(rest) < 2 {
		return "", 0, nil, false
	}
	port = binary.BigEndian.Uint16(rest[:2])
	return host, port, rest[2:], true
}

// DialSOCKS5 connects to a SOCKS5 server at proxyAddr and opens a tunnel to targetHost:targetPort.
func DialSOCKS5(ctx context.Context, proxyAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	if len(targetHost) == 0 || len(targetHost) > 255 {
		return nil, fmt.Errorf("invalid target hostname length %d", len(targetHost))
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to SOCKS5 proxy %s: %w", proxyAddr, err)
	}

	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if deadline, has := ctx.Deadline(); has {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=NOAUTH
	if _, err := conn.Write([]byte{socks5Version, 1, authNoAuth}); err != nil {
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return nil, fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if methodResp[0] != socks5Version || methodResp[1] != authNoAuth {
		return nil, fmt.Errorf("socks5 auth rejected: %v", methodResp)
	}

	// Connect request using domain address type (or IP if already parsed).
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, socks5Version, cmdConnect, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, atypIPv4)
			req = append(req, ip4...)
		} else {
			req = append(req, atypIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, atypDomain, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], targetPort)
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("socks5 connect request: %w", err)
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return nil, fmt.Errorf("socks5 connect reply: %w", err)
	}
	if replyHdr[0] != socks5Version || replyHdr[1] != repSucceeded {
		return nil, fmt.Errorf("socks5 connect failed with code 0x%02x", replyHdr[1])
	}
	// Drain bound address + port.
	if _, err := readSOCKS5Addr(conn, replyHdr[3]); err != nil {
		return nil, fmt.Errorf("socks5 drain bound addr: %w", err)
	}
	var bndPort [2]byte
	if _, err := io.ReadFull(conn, bndPort[:]); err != nil {
		return nil, fmt.Errorf("socks5 drain bound port: %w", err)
	}

	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

// socks5ReplyForError maps a dial error to the closest RFC 1928 reply
// code, so clients can tell "no route / not allowed" apart from a
// refused connection on a reachable host.
func socks5ReplyForError(err error) byte {
	switch {
	case errors.Is(err, mux.ErrNoRoute):
		return repNotAllowed
	case errors.Is(err, mux.ErrNetworkUnavailable):
		return repHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		return repConnectionRefused
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return repHostUnreachable
		}
		return repGeneralFailure
	}
}

func relayBidirectional(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	// One direction finished. Give the other a bounded grace period to
	// drain, then force-close so a peer that never EOFs cannot pin the
	// connection (and its goroutines) forever.
	timer := time.AfterFunc(relayGrace(), func() {
		_ = a.Close()
		_ = b.Close()
	})
	<-done
	timer.Stop()
}
