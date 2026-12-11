package decknexus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Client communicates with a DeckNexus portal over HTTPS/HTTP while preserving CSRF Origin and session cookies.
type Client struct {
	baseURL    string
	origin     string
	httpClient *http.Client
}

// PublicConfig mirrors GET /api/config/public.
type PublicConfig struct {
	PortalName         string `json:"portalName"`
	PublicURL          string `json:"publicUrl"`
	HeadscalePublicURL string `json:"headscalePublicUrl"`
}

// LoginResponse mirrors POST /api/auth/login.
type LoginResponse struct {
	User struct {
		Username    string   `json:"username"`
		DisplayName string   `json:"displayName"`
		Groups      []string `json:"groups"`
		IsAdmin     bool     `json:"isAdmin"`
		AuthMode    string   `json:"authMode"`
	} `json:"user"`
}

// PreAuthOptions configures POST /api/decks/preauth.
type PreAuthOptions struct {
	Reusable   bool `json:"reusable"`
	Ephemeral  bool `json:"ephemeral"`
	TTLMinutes int  `json:"ttlMinutes"`
}

// PreAuthResponse mirrors POST /api/decks/preauth.
type PreAuthResponse struct {
	PreAuthKey struct {
		ID        string `json:"id"`
		Key       string `json:"key"`
		Reusable  bool   `json:"reusable"`
		Ephemeral bool   `json:"ephemeral"`
		ExpiresAt string `json:"expiration"`
	} `json:"preAuthKey"`
	Command string `json:"command"`
}

// NexusNetwork represents a subnet entry returned by GET /api/nexus.
type NexusNetwork struct {
	Prefix   string `json:"prefix"`
	NodeName string `json:"nodeName"`
	Enabled  bool   `json:"enabled"`
	Granted  bool   `json:"granted"`
}

// NexusResponse mirrors GET /api/nexus.
type NexusResponse struct {
	UserGroups []string       `json:"userGroups"`
	IsAdmin    bool           `json:"isAdmin"`
	Networks   []NexusNetwork `json:"networks"`
}

// NewClient creates a DeckNexus API client bound to portalURL.
func NewClient(portalURL string) (*Client, error) {
	raw := strings.TrimRight(strings.TrimSpace(portalURL), "/")
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid DeckNexus URL %q", portalURL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported DeckNexus URL scheme %q", parsed.Scheme)
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("DeckNexus URL %q uses plaintext http; credentials would be sent unencrypted (use https, or a loopback portal for local development)", portalURL)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}

	return &Client{
		baseURL: raw,
		origin:  parsed.Scheme + "://" + parsed.Host,
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
			Jar:     jar,
		},
	}, nil
}

// PublicConfig fetches unauthenticated portal configuration, including headscalePublicUrl.
func (c *Client) PublicConfig(ctx context.Context) (*PublicConfig, error) {
	var out PublicConfig
	if err := c.doJSON(ctx, http.MethodGet, "/api/config/public", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Login authenticates with DeckNexus and stores the returned session cookie in the client's jar.
func (c *Client) Login(ctx context.Context, username, password string) (*LoginResponse, error) {
	payload := struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{
		Username: username,
		Password: password,
	}
	var out LoginResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/auth/login", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MintPreAuthKey creates a Headscale Pre-Auth Key via POST /api/decks/preauth.
func (c *Client) MintPreAuthKey(ctx context.Context, opts PreAuthOptions) (*PreAuthResponse, error) {
	if opts.TTLMinutes <= 0 {
		opts.TTLMinutes = 60
	}
	var out PreAuthResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/decks/preauth", opts, &out); err != nil {
		return nil, err
	}
	if out.PreAuthKey.Key == "" {
		return nil, fmt.Errorf("DeckNexus preauth response missing key")
	}
	return &out, nil
}

// Nexus fetches the authenticated user's granted network matrix from GET /api/nexus.
func (c *Client) Nexus(ctx context.Context) (*NexusResponse, error) {
	var out NexusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/nexus", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// GrantedCIDRs extracts unique, normalized CIDR prefixes where granted && enabled.
func GrantedCIDRs(resp *NexusResponse) []string {
	cidrs, _ := GrantedCIDRsDetailed(resp)
	return cidrs
}

// GrantedCIDRsDetailed is GrantedCIDRs plus the granted prefixes that
// could not be parsed, so callers can surface them instead of silently
// leaving a granted subnet unrouted.
func GrantedCIDRsDetailed(resp *NexusResponse) (cidrs []string, skipped []string) {
	if resp == nil {
		return nil, nil
	}
	seen := make(map[netip.Prefix]struct{})
	for _, n := range resp.Networks {
		if !n.Granted || !n.Enabled {
			continue
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(n.Prefix))
		if err != nil {
			skipped = append(skipped, n.Prefix)
			continue
		}
		pfx = pfx.Masked()
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		cidrs = append(cidrs, pfx.String())
	}
	return cidrs, skipped
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &apiErr) == nil && apiErr.Error != "" {
			return fmt.Errorf("%s %s failed (%d): %s", method, path, resp.StatusCode, apiErr.Error)
		}
		return fmt.Errorf("%s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	if respBody != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}
