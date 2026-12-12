package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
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

func init() {
	handshakeTimeoutNanos.Store(int64(10 * time.Second))
	relayGraceNanos.Store(int64(60 * time.Second))
}

func handshakeTimeout() time.Duration { return time.Duration(handshakeTimeoutNanos.Load()) }
func relayGrace() time.Duration       { return time.Duration(relayGraceNanos.Load()) }

// SOCKS5Server serves RFC 1928 SOCKS5 CONNECT requests via a mux.Router.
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
	if req[1] != cmdConnect {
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
