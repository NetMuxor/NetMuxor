package control

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"netmuxor/internal/mux"
)

type fakeProvider struct{ reloaded bool }

func (f *fakeProvider) Status(ctx context.Context) []mux.NetworkStatus {
	return []mux.NetworkStatus{{Name: "hs1", BackendState: "Running", Domains: []string{"hs1.internal"}}}
}
func (f *fakeProvider) Explain(host string) mux.Decision {
	return mux.Decision{Host: host, Network: "hs1", Fallback: "direct"}
}

func TestControlStatusRouteReload(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "control.sock")
	provider := &fakeProvider{}
	srv, err := StartServer(sock, provider, func(ctx context.Context) error {
		provider.reloaded = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	ctx := context.Background()
	statuses, err := ClientStatus(ctx, sock)
	if err != nil || len(statuses) != 1 || statuses[0].Name != "hs1" {
		t.Fatalf("ClientStatus = %+v, %v", statuses, err)
	}
	dec, err := ClientRoute(ctx, sock, "db.hs1.internal:5432")
	if err != nil || dec.Network != "hs1" {
		t.Fatalf("ClientRoute = %+v, %v", dec, err)
	}
	if err := ClientReload(ctx, sock); err != nil {
		t.Fatalf("ClientReload: %v", err)
	}
	if !provider.reloaded {
		t.Fatal("reload func not called")
	}

	// A second daemon on the same socket must be refused.
	if _, err := StartServer(sock, provider, nil); err == nil {
		t.Fatal("expected second StartServer to fail")
	}
}

func TestControlReloadErrorSurfaces(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "control.sock")
	srv, err := StartServer(sock, &fakeProvider{}, func(ctx context.Context) error {
		return errors.New("changing proxy.socks5_addr requires a restart")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())
	if err := ClientReload(context.Background(), sock); err == nil {
		t.Fatal("expected reload error")
	}
}
