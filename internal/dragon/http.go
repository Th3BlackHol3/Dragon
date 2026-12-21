package dragon

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxResponseBytes = 1 << 20

type responseData struct {
	Status int
	Header http.Header
	Body   string
}

type rateGate struct {
	mu       sync.Mutex
	last     map[string]time.Time
	interval time.Duration
}

func newRateGate(perSecond float64) *rateGate {
	g := &rateGate{last: map[string]time.Time{}}
	if perSecond > 0 {
		g.interval = time.Duration(float64(time.Second) / perSecond)
	}
	return g
}
func (g *rateGate) Wait(ctx context.Context, host string) error {
	if g.interval <= 0 {
		return nil
	}
	g.mu.Lock()
	now := time.Now()
	next := g.last[host].Add(g.interval)
	if next.Before(now) {
		next = now
	}
	g.last[host] = next
	g.mu.Unlock()
	wait := time.Until(next)
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newHTTPClient(cfg Config, scope Scope) (*http.Client, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureTLS}, MaxIdleConns: cfg.Concurrency * 2, MaxIdleConnsPerHost: cfg.Concurrency, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout, ExpectContinueTimeout: time.Second}
	if cfg.Proxy != "" {
		u, err := url.Parse(cfg.Proxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("proxy must be an http(s) URL")
		}
		if !cfg.AllowPrivate {
			return nil, fmt.Errorf("--proxy requires --allow-private-targets because the proxy resolves target hosts")
		}
		tr.Proxy = http.ProxyURL(u)
	} else {
		dialer := &net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if cfg.AllowPrivate {
				return dialer.DialContext(ctx, network, address)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses for %s", host)
			}
			for _, ip := range ips {
				if isNonPublicIP(ip.IP) {
					return nil, fmt.Errorf("refusing connection to non-public address %s (use --allow-private-targets only for authorized internal testing)", ip.IP)
				}
			}
			var last error
			for _, ip := range ips {
				conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
				if e == nil {
					return conn, nil
				}
				last = e
			}
			return nil, last
		}
	}
	client := &http.Client{Transport: tr, Timeout: cfg.Timeout}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if cfg.NoRedirect {
			return http.ErrUseLastResponse
		}
		if len(via) >= 5 {
			return fmt.Errorf("stopped after 5 redirects")
		}
		if !scope.AllowsURL(req.URL.String()) {
			return fmt.Errorf("redirect blocked: destination is outside authorized scope")
		}
		return nil
	}
	return client, nil
}

func isNonPublicIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || !ip.IsGlobalUnicast()
}

func doRequest(ctx context.Context, client *http.Client, gate *rateGate, host string, method, rawURL string, headers map[string]string, body string) (responseData, error) {
	if err := gate.Wait(ctx, host); err != nil {
		return responseData{}, err
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return responseData{}, err
	}
	for k, v := range headers {
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return responseData{}, fmt.Errorf("invalid header contains newline")
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return responseData{}, err
	}
	defer resp.Body.Close()
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if readErr != nil {
		return responseData{Status: resp.StatusCode, Header: resp.Header}, readErr
	}
	return responseData{Status: resp.StatusCode, Header: resp.Header, Body: string(b)}, nil
}
