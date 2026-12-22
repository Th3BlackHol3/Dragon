package dragon

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	interactshclient "github.com/projectdiscovery/interactsh/pkg/client"
	interactshserver "github.com/projectdiscovery/interactsh/pkg/server"
)

const (
	oastPollInterval     = 2 * time.Second
	oastCollectionWindow = 20 * time.Second
)

type OASTProvider interface {
	Register(mode Mode) (token, callbackURL, callbackHost string, err error)
	Events(token string) []OASTEvent
	Close() error
}

type OASTFactory func(domain, authToken string) (OASTProvider, error)

type InteractshOAST struct {
	client     *interactshclient.Client
	domain     string
	registerMu sync.Mutex
	mu         sync.RWMutex
	byID       map[string]string
	events     map[string][]OASTEvent
}

// ValidateOASTDomain accepts a host name (not a URL), matching Interactsh's
// -server convention. This prevents accidentally treating a callback URL as
// an Interactsh control-plane server.
func ValidateOASTDomain(value string) (string, error) {
	value = strings.TrimSpace(strings.TrimSuffix(value, "."))
	if value == "" {
		return "", fmt.Errorf("--oast-domain is required for blind/OAST tests (example: oast.pro)")
	}
	if strings.Contains(value, "://") || strings.ContainsAny(value, "/?#@") {
		return "", fmt.Errorf("--oast-domain must be a host name only (example: oast.pro), not a URL")
	}
	u, err := url.Parse("https://" + value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid Interactsh domain %q", value)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return "", fmt.Errorf("--oast-domain must be a DNS name, not an IP address")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("invalid Interactsh domain %q", value)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("invalid Interactsh domain %q", value)
			}
		}
	}
	if u.Port() != "" {
		return "", fmt.Errorf("--oast-domain accepts a DNS name only; custom ports are not supported by the Interactsh client")
	}
	return host, nil
}

func NewInteractshOAST(domain, authToken string) (*InteractshOAST, error) {
	domain, err := ValidateOASTDomain(domain)
	if err != nil {
		return nil, err
	}
	opts := *interactshclient.DefaultOptions // never mutate the SDK's global default options
	opts.ServerURL = domain
	opts.Token = strings.TrimSpace(authToken)
	opts.DisableHTTPFallback = true
	c, err := interactshclient.New(&opts)
	if err != nil {
		return nil, fmt.Errorf("initialize Interactsh client for %s: %w", domain, err)
	}
	p := &InteractshOAST{client: c, domain: domain, byID: map[string]string{}, events: map[string][]OASTEvent{}}
	if err := c.StartPolling(oastPollInterval, p.onInteraction); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("start Interactsh polling: %w", err)
	}
	return p, nil
}

func (p *InteractshOAST) Register(mode Mode) (token, callbackURL, callbackHost string, err error) {
	if p == nil || p.client == nil {
		return "", "", "", fmt.Errorf("Interactsh client is not initialized")
	}
	// The SDK returns a new callback URL on every call. Serialize allocation so
	// concurrent scan workers cannot race while creating per-input tokens.
	p.registerMu.Lock()
	defer p.registerMu.Unlock()
	host := strings.TrimSpace(p.client.URL())
	if strings.Contains(host, "://") {
		parsed, parseErr := url.Parse(host)
		if parseErr != nil {
			return "", "", "", fmt.Errorf("Interactsh returned an invalid callback URL: %w", parseErr)
		}
		host = parsed.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	parsed, parseErr := url.Parse("https://" + host)
	if parseErr != nil || parsed.Hostname() == "" || !strings.HasSuffix(parsed.Hostname(), "."+p.domain) {
		return "", "", "", fmt.Errorf("Interactsh returned callback host outside configured server domain %q", p.domain)
	}
	token = host
	label := strings.SplitN(host, ".", 2)[0]
	p.mu.Lock()
	p.byID[host] = token
	p.byID[label] = token
	p.events[token] = nil
	p.mu.Unlock()

	scheme := "https"
	if mode == ModeSSRF || mode == ModeBlindSSRF || mode == ModeCMDI {
		scheme = "http"
	}
	return token, scheme + "://" + host, host, nil
}

func (p *InteractshOAST) onInteraction(i *interactshserver.Interaction) {
	if i == nil {
		return
	}
	fullID := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(i.FullId)), ".")
	p.mu.Lock()
	defer p.mu.Unlock()
	token := p.byID[fullID]
	if token == "" {
		// Some Interactsh-compatible servers return only the correlated leftmost
		// label in FullId. Match only a complete label, never a loose substring.
		for alias, candidate := range p.byID {
			if fullID == alias || strings.HasPrefix(fullID, alias+".") || strings.HasSuffix(fullID, "."+alias) {
				token = candidate
				break
			}
		}
	}
	if token == "" {
		return
	}
	observed := i.Timestamp
	if observed.IsZero() {
		observed = time.Now().UTC()
	}
	remoteIP := strings.TrimSpace(i.RemoteAddress)
	if host, _, err := net.SplitHostPort(remoteIP); err == nil {
		remoteIP = host
	}
	method := strings.ToUpper(strings.TrimSpace(i.Protocol))
	if strings.EqualFold(i.Protocol, "http") || strings.EqualFold(i.Protocol, "https") {
		if first := strings.SplitN(i.RawRequest, "\n", 2)[0]; first != "" {
			fields := strings.Fields(first)
			if len(fields) > 0 {
				method = strings.ToUpper(fields[0])
			}
		}
	}
	event := OASTEvent{Token: token, Time: observed.UTC(), Method: method, Protocol: strings.ToLower(i.Protocol), RemoteIP: remoteIP, RequestExcerpt: excerpt(i.RawRequest, 500)}
	if len(p.events[token]) < 32 {
		p.events[token] = append(p.events[token], event)
	}
}

func (p *InteractshOAST) Events(token string) []OASTEvent {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]OASTEvent(nil), p.events[token]...)
}

func (p *InteractshOAST) Close() error {
	if p == nil || p.client == nil {
		return nil
	}
	_ = p.client.StopPolling()
	return p.client.Close()
}
