package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"netmuxor/internal/mux"
)

func TestSOCKS5ReplyForError(t *testing.T) {
	tests := []struct {
		err  error
		want byte
	}{
		{fmt.Errorf("wrap: %w", mux.ErrNoRoute), repNotAllowed},
		{fmt.Errorf("wrap: %w", mux.ErrNetworkUnavailable), repHostUnreachable},
		{fmt.Errorf("wrap: %w", syscall.ECONNREFUSED), repConnectionRefused},
		{errors.New("other"), repGeneralFailure},
	}
	for _, tc := range tests {
		if got := socks5ReplyForError(tc.err); got != tc.want {
			t.Errorf("socks5ReplyForError(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

func TestRelayGraceForceCloses(t *testing.T) {
	old := relayGraceNanos.Load()
	relayGraceNanos.Store(int64(100 * time.Millisecond))
	defer relayGraceNanos.Store(old)

	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	done := make(chan struct{})
	go func() {
		relayBidirectional(a1, b1)
		close(done)
	}()
	// EOF one direction; the other peer never sends or closes.
	_ = a2.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not force-close after grace period")
	}
}

func TestSOCKS5HandshakeDeadline(t *testing.T) {
	old := handshakeTimeoutNanos.Load()
	handshakeTimeoutNanos.Store(int64(100 * time.Millisecond))
	defer handshakeTimeoutNanos.Store(old)

	router := newTestRouter(t, startEchoServer(t), "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewSOCKS5Server(router, t.Logf)
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Send nothing; the server must drop us at the handshake deadline.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected server to close stalled handshake")
	}
}
