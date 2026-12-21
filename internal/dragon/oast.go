package dragon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type OASTServer struct {
	mu      sync.Mutex
	server  *http.Server
	baseURL string
	tokens  map[string][]OASTEvent
}

func NewOASTServer(listen, advertisedURL string) (*OASTServer, error) {
	if strings.TrimSpace(advertisedURL) == "" {
		return nil, nil
	}
	if listen == "" {
		listen = "127.0.0.1:8089"
	}
	parsed, err := url.Parse(strings.TrimSpace(advertisedURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("--oast-url must be an http(s) base URL without credentials, query, or fragment")
	}
	o := &OASTServer{baseURL: strings.TrimRight(parsed.String(), "/"), tokens: map[string][]OASTEvent{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", o.handle)
	o.server = &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second}
	return o, nil
}

func (o *OASTServer) Start() error {
	if o == nil {
		return nil
	}
	ln, err := net.Listen("tcp", o.server.Addr)
	if err != nil {
		return err
	}
	go func() { _ = o.server.Serve(ln) }()
	return nil
}

func (o *OASTServer) Close(ctx context.Context) {
	if o != nil {
		_ = o.server.Shutdown(ctx)
	}
}

func (o *OASTServer) Register() (string, string, error) {
	if o == nil {
		return "", "", fmt.Errorf("OAST receiver is not enabled; configure --oast-url")
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(b)
	o.mu.Lock()
	o.tokens[token] = nil
	o.mu.Unlock()
	return token, o.baseURL + "/" + token, nil
}

func (o *OASTServer) Events(token string) []OASTEvent {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]OASTEvent(nil), o.tokens[token]...)
}

func (o *OASTServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.Trim(strings.TrimSpace(r.URL.Path), "/")
	parts := strings.Split(path, "/")
	token := parts[len(parts)-1]
	o.mu.Lock()
	if _, ok := o.tokens[token]; !ok {
		o.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if len(o.tokens[token]) < 16 {
		o.tokens[token] = append(o.tokens[token], OASTEvent{Token: token, Time: time.Now().UTC(), Method: r.Method, RemoteIP: ip, UserAgent: r.UserAgent()})
	}
	o.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
