package decknexus

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientFlowAndCsrfHeaders(t *testing.T) {
	const sessionCookieName = "decknexus_session"
	const sessionToken = "signed-session-token-123"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if gotOrigin := r.Header.Get("Origin"); gotOrigin != srv.URL {
				http.Error(w, `{"error":"Origin mismatch"}`, http.StatusForbidden)
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				http.Error(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
				return
			}
		}

		switch r.URL.Path {
		case "/api/config/public":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"portalName":         "DeckNexus Axonwall",
				"publicUrl":          srv.URL,
				"headscalePublicUrl": "https://mesh.axonwall.com",
			})
		case "/api/auth/login":
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username != "alice" || body.Password != "s3cr3t" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid username or password"})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user": map[string]any{
					"username": "alice",
					"groups":   []string{"eng", "ops"},
					"isAdmin":  false,
					"authMode": "ldap",
				},
			})
		case "/api/decks/preauth":
			c, err := r.Cookie(sessionCookieName)
			if err != nil || c.Value != sessionToken {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized"})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"preAuthKey": map[string]any{
					"id":  "1",
					"key": "hskey-minted-abc",
				},
				"command": "tailscale up --login-server=https://mesh.axonwall.com --authkey=hskey-minted-abc",
			})
		case "/api/nexus":
			c, err := r.Cookie(sessionCookieName)
			if err != nil || c.Value != sessionToken {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userGroups": []string{"eng", "ops"},
				"isAdmin":    false,
				"networks": []map[string]any{
					{"prefix": "10.42.1.5/24", "nodeName": "fw-1", "enabled": true, "granted": true},
					{"prefix": "10.42.1.0/24", "nodeName": "fw-2", "enabled": true, "granted": true},
					{"prefix": "10.99.0.0/16", "nodeName": "fw-sec", "enabled": true, "granted": false},
					{"prefix": "10.88.0.0/16", "nodeName": "fw-old", "enabled": false, "granted": true},
					{"prefix": "fd42::/48", "nodeName": "fw-v6", "enabled": true, "granted": true},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx := context.Background()
	pub, err := client.PublicConfig(ctx)
	if err != nil {
		t.Fatalf("PublicConfig failed: %v", err)
	}
	if pub.HeadscalePublicURL != "https://mesh.axonwall.com" {
		t.Fatalf("unexpected HeadscalePublicURL: %q", pub.HeadscalePublicURL)
	}

	if _, err := client.Login(ctx, "alice", "wrong"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 on bad password, got %v", err)
	}

	loginResp, err := client.Login(ctx, "alice", "s3cr3t")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if loginResp.User.Username != "alice" {
		t.Fatalf("unexpected username: %q", loginResp.User.Username)
	}

	preAuth, err := client.MintPreAuthKey(ctx, PreAuthOptions{TTLMinutes: 60})
	if err != nil {
		t.Fatalf("MintPreAuthKey failed: %v", err)
	}
	if preAuth.PreAuthKey.Key != "hskey-minted-abc" {
		t.Fatalf("unexpected key: %q", preAuth.PreAuthKey.Key)
	}

	nexus, err := client.Nexus(ctx)
	if err != nil {
		t.Fatalf("Nexus failed: %v", err)
	}
	cidrs := GrantedCIDRs(nexus)
	if len(cidrs) != 2 || cidrs[0] != "10.42.1.0/24" || cidrs[1] != "fd42::/48" {
		t.Fatalf("unexpected GrantedCIDRs: %v", cidrs)
	}
}
