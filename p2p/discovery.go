package p2p

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type DiscoveredCand struct {
	Type string // host | srflx | public
	Addr string
}

type DiscoveredPeer struct {
	ID    string
	Cands []DiscoveredCand
}

// DiscoveryClient talks to an aran-discovery / BlockServer /p2p/* HTTP service.
type DiscoveryClient struct {
	baseURL    string
	group      string
	port       int
	token      string
	peerID     string
	httpClient *http.Client

	mu       sync.RWMutex
	stunAddr string
	publicIP string
}

func NewDiscoveryClient(baseURL, group string, port int, token, peerID string) *DiscoveryClient {
	return &DiscoveryClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		group:      group,
		port:       port,
		token:      token,
		peerID:     peerID,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *DiscoveryClient) StunAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stunAddr
}

func (c *DiscoveryClient) PublicIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.publicIP
}

func (c *DiscoveryClient) Register(ctx context.Context) (string, error) {
	body := map[string]any{
		"group": c.group,
		"token": c.token,
		"id":    c.peerID,
		"port":  c.port,
		"cands": localHostCandidates(c.port),
	}
	raw, err := c.doJSON(ctx, http.MethodPost, "/register", body)
	if err != nil {
		return "", err
	}
	var res struct {
		OK       bool   `json:"ok"`
		ID       string `json:"id"`
		PublicIP string `json:"public_ip"`
		UDPAddr  string `json:"udp_addr"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", err
	}
	if !res.OK {
		return "", fmt.Errorf("discovery register rejected")
	}
	c.mu.Lock()
	c.stunAddr = res.UDPAddr
	c.publicIP = res.PublicIP
	c.mu.Unlock()
	return res.UDPAddr, nil
}

func (c *DiscoveryClient) Heartbeat(ctx context.Context) error {
	body := map[string]any{
		"group": c.group,
		"token": c.token,
		"id":    c.peerID,
		"port":  c.port,
		"cands": localHostCandidates(c.port),
	}
	_, err := c.doJSON(ctx, http.MethodPost, "/heartbeat", body)
	return err
}

func (c *DiscoveryClient) Unregister(ctx context.Context) error {
	body := map[string]any{
		"group": c.group,
		"token": c.token,
		"id":    c.peerID,
	}
	_, err := c.doJSON(ctx, http.MethodDelete, "/unregister", body)
	return err
}

func (c *DiscoveryClient) RefreshPeers(ctx context.Context) ([]DiscoveredPeer, error) {
	q := url.Values{"group": {c.group}, "self": {c.peerID}}
	if c.token != "" {
		q.Set("token", c.token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/peers?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery peers HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var res struct {
		Peers []struct {
			ID    string `json:"id"`
			Cands []struct {
				T string `json:"t"`
				A string `json:"a"`
			} `json:"cands"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]DiscoveredPeer, 0, len(res.Peers))
	for _, p := range res.Peers {
		dp := DiscoveredPeer{ID: p.ID}
		for _, cd := range p.Cands {
			if cd.A != "" {
				dp.Cands = append(dp.Cands, DiscoveredCand{Type: cd.T, Addr: cd.A})
			}
		}
		if len(dp.Cands) > 0 {
			out = append(out, dp)
		}
	}
	return out, nil
}

func (c *DiscoveryClient) doJSON(ctx context.Context, method, path string, payload any) ([]byte, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("discovery %s HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// localHostCandidates enumerates usable non-loopback LAN IPs (up to 8) for direct LAN UDP exchange.
func localHostCandidates(port int) []string {
	if port <= 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	portStr := strconv.Itoa(port)
	var out []string
	seen := make(map[string]bool)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			// Prefer IPv4 first
			if ip4 := ip.To4(); ip4 != nil {
				cand := net.JoinHostPort(ip4.String(), portStr)
				if !seen[cand] {
					seen[cand] = true
					out = append(out, cand)
				}
			}
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}
