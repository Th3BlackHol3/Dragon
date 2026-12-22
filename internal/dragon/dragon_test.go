package dragon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestScopeAllowsExactAndSubdomainsOnly(t *testing.T) {
	s, err := NewScope([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://example.com", "https://api.example.com/v1", "http://a.b.example.com"} {
		if !s.AllowsURL(raw) {
			t.Errorf("expected in-scope URL: %s", raw)
		}
	}
	for _, raw := range []string{"https://evil-example.com", "https://example.com.attacker.invalid", "file:///etc/passwd", "https://user@example.com"} {
		if s.AllowsURL(raw) {
			t.Errorf("unexpectedly accepted out-of-scope URL: %s", raw)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	got, err := NormalizeTarget("example.com/a?q=1#fragment")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.com/a?q=1" {
		t.Fatalf("unexpected normalized URL: %s", got)
	}
	if _, err := NormalizeTarget("ftp://example.com"); err == nil {
		t.Fatal("expected FTP scheme to be rejected")
	}
}

func TestExtractFormsPreservesControlsAndResolvesAction(t *testing.T) {
	page := `<form action="/submit" method="post"><input type="hidden" name="csrf" value="a&amp;b"><input name="q" value="old"><textarea name="note">hello</textarea><input type="password" name="pw" value="secret"></form>`
	forms := ExtractForms(page, "https://example.com/search")
	if len(forms) != 1 {
		t.Fatalf("expected one form, got %d", len(forms))
	}
	if forms[0].Action != "https://example.com/submit" || forms[0].Method != "POST" {
		t.Fatalf("unexpected form metadata: %+v", forms[0])
	}
	if len(forms[0].Fields) != 3 {
		t.Fatalf("expected three safe fields, got %+v", forms[0].Fields)
	}
	if forms[0].Fields[0].Value != "a&b" {
		t.Fatalf("HTML entity not decoded: %+v", forms[0].Fields[0])
	}
}

func TestParseDiscoveredJSONL(t *testing.T) {
	data := []byte("{\"url\":\"https://example.com/a\",\"meta\":{\"endpoint\":\"https://example.com/b\"}}\nhttps://example.com/c\n")
	got := parseDiscovered(data)
	if len(got) != 3 {
		t.Fatalf("expected 3 URLs, got %#v", got)
	}
}

func TestRunScanSupportsCombinedXSSAndSSRFModes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "xss=%s ssrf=%s", r.URL.Query().Get("x"), r.URL.Query().Get("url"))
	}))
	defer server.Close()
	xssFile := writeTemp(t, "xss.txt", "DRAGON-XSS-COMBINED\n")
	ssrfFile := writeTemp(t, "ssrf.txt", "DRAGON-SSRF-COMBINED\n")
	cfg := Config{Target: server.URL + "/?x=seed&url=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeXSS, ModeSSRF}, PayloadFiles: map[string]string{"xss": xssFile, "ssrf": ssrfFile}, Forms: false, Concurrency: 2, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 20, NoDiscovery: true}
	report, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[Mode]bool{}
	for _, finding := range report.Findings {
		if finding.Confidence == "low" && strings.Contains(finding.Evidence, "reflected verbatim") {
			seen[finding.Mode] = true
		}
	}
	if !seen[ModeXSS] || !seen[ModeSSRF] {
		t.Fatalf("expected both XSS and SSRF reflection checks in one scan; findings=%+v errors=%v", report.Findings, report.Errors)
	}
}

func TestRunScanDetectsReflectedXSSMarkerOnLocalMock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html><body>"+r.URL.Query().Get("q")+"</body></html>")
	}))
	defer server.Close()
	payloadFile := writeTemp(t, "xss.txt", "DRAGON-UNIT-TEST-MARKER\n")
	cfg := Config{Target: server.URL + "/?q=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeXSS}, PayloadFiles: map[string]string{"xss": payloadFile}, Forms: false, Concurrency: 2, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 20, NoDiscovery: true}
	report, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.RequestsSent < 2 {
		t.Fatalf("expected page fetch plus injection request, got %d", report.RequestsSent)
	}
	found := false
	for _, f := range report.Findings {
		if f.Mode == ModeXSS && strings.Contains(f.Evidence, "reflected verbatim") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected reflected XSS marker finding; got %+v; errors=%v", report.Findings, report.Errors)
	}
}

func TestRunScanPreservesOtherFormFields(t *testing.T) {
	var observed bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/form" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form action="/submit" method="post"><input type="hidden" name="csrf" value="keep-me"><input name="q" value="original"></form>`)
			return
		}
		if r.URL.Path == "/submit" {
			_ = r.ParseForm()
			if r.Form.Get("csrf") == "keep-me" && r.Form.Get("q") == "DRAGON-FORM-MARKER" {
				observed = true
			}
			_, _ = fmt.Fprint(w, r.Form.Encode())
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	payloadFile := writeTemp(t, "form.txt", "DRAGON-FORM-MARKER\n")
	cfg := Config{Target: server.URL + "/form", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeXSS}, PayloadFiles: map[string]string{"xss": payloadFile}, Forms: true, Concurrency: 2, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 20, NoDiscovery: true}
	_, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !observed {
		t.Fatal("form injection did not preserve the other form field values")
	}
}

type mockOASTProvider struct {
	server *httptest.Server
	mu     sync.Mutex
	seq    int
	events map[string][]OASTEvent
}

func newMockOASTProvider() *mockOASTProvider {
	m := &mockOASTProvider{events: map[string][]OASTEvent{}}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.URL.Path, "/")
		m.mu.Lock()
		m.events[token] = append(m.events[token], OASTEvent{Token: token, Time: time.Now().UTC(), Method: r.Method, Protocol: "http", RemoteIP: "127.0.0.1"})
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	return m
}

func (m *mockOASTProvider) Register(mode Mode) (string, string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	token := fmt.Sprintf("test-token-%d", m.seq)
	return token, m.server.URL + "/" + token, m.server.Listener.Addr().String(), nil
}

func (m *mockOASTProvider) Events(token string) []OASTEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]OASTEvent(nil), m.events[token]...)
}

func (m *mockOASTProvider) Close() error {
	m.server.Close()
	return nil
}

func TestRunScanCorrelatesInteractshCallbacksForBlindAndDirectSSRF(t *testing.T) {
	tests := []struct {
		name       string
		mode       Mode
		payloadKey string
		title      string
	}{
		{name: "blind XSS", mode: ModeBlindXSS, payloadKey: "blind-xss", title: "Blind XSS callback observed (browser JavaScript execution not independently confirmed)"},
		{name: "blind SSRF", mode: ModeBlindSSRF, payloadKey: "blind-ssrf", title: "Blind SSRF out-of-band interaction observed"},
		{name: "SSRF callback mode", mode: ModeSSRF, payloadKey: "ssrf", title: "SSRF out-of-band interaction observed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provider := newMockOASTProvider()
			defer provider.Close()
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, name := range []string{"url", "endpoint"} {
					callback := r.URL.Query().Get(name)
					if callback != "" && callback != "seed" {
						resp, err := http.Get(callback)
						if err == nil {
							_ = resp.Body.Close()
						}
					}
				}
				_, _ = fmt.Fprint(w, "callback interaction simulated")
			}))
			defer target.Close()
			payloadFile := writeTemp(t, tc.payloadKey+".txt", "{{CALLBACK}}\n")
			cfg := Config{Target: target.URL + "/fetch?url=seed&endpoint=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{tc.mode}, PayloadFiles: map[string]string{tc.payloadKey: payloadFile}, Forms: false, Concurrency: 1, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 20, NoDiscovery: true, OASTDomain: "oast.pro", OASTCollectionWindow: 50 * time.Millisecond}
			factory := func(domain, authToken string) (OASTProvider, error) { return provider, nil }
			report, err := runScanWithOASTFactory(context.Background(), cfg, factory)
			if err != nil {
				t.Fatal(err)
			}
			foundTokens := map[string]bool{}
			for _, f := range report.Findings {
				if f.Mode == tc.mode && f.Title == tc.title && len(f.OASTEvents) > 0 {
					foundTokens[f.OASTEvents[0].Token] = true
				}
			}
			if len(foundTokens) < 2 {
				t.Fatalf("expected unique per-input-point Interactsh correlations, got %+v; errors=%v", report.Findings, report.Errors)
			}
		})
	}
}

func TestBlindXSSRequiresOASTCallbackTemplate(t *testing.T) {
	payloadFile := writeTemp(t, "blind-xss.txt", "https://{{CALLBACK_HOST}}/dragon-xss-check\n")
	payloads, err := loadPayloads(Config{Modes: []Mode{ModeBlindXSS}, PayloadFiles: map[string]string{"blind-xss": payloadFile}})
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads[ModeBlindXSS]) != 1 || !hasCallbackPlaceholder(payloads[ModeBlindXSS][0]) {
		t.Fatalf("expected Blind XSS callback template, got %#v", payloads)
	}
}

func TestCallbackModesRequireInteractshDomain(t *testing.T) {
	payloadFile := writeTemp(t, "blind-ssrf.txt", "{{CALLBACK}}\n")
	cfg := Config{
		Target:         "https://example.com/fetch?url=seed",
		AllowedDomains: []string{"example.com"},
		Authorized:     true,
		Modes:          []Mode{ModeBlindSSRF},
		PayloadFiles:   map[string]string{"blind-ssrf": payloadFile},
		Forms:          false,
		NoDiscovery:    true,
	}
	_, err := runScanWithOASTFactory(context.Background(), cfg, func(string, string) (OASTProvider, error) {
		t.Fatal("OAST provider must not be initialized without a valid domain")
		return nil, nil
	})
	if err == nil || !strings.Contains(err.Error(), "--oast-domain is required") {
		t.Fatalf("expected explicit Interactsh domain error, got %v", err)
	}
}

func TestValidateOASTDomain(t *testing.T) {
	for _, value := range []string{"https://oast.pro", "https://user:pass@oast.pro", "oast.pro/path", "127.0.0.1", "oast.pro?x=1", "oast.pro:9443"} {
		if _, err := ValidateOASTDomain(value); err == nil {
			t.Errorf("expected invalid Interactsh domain to be rejected: %s", value)
		}
	}
	for _, value := range []string{"oast.pro", "custom.oast.example"} {
		if got, err := ValidateOASTDomain(value); err != nil || got != value {
			t.Errorf("valid domain rejected or normalized incorrectly: input=%q output=%q err=%v", value, got, err)
		}
	}
}

func TestCallbackPlaceholderReplacement(t *testing.T) {
	got := replaceCallbackPlaceholders("https://{{CALLBACK_HOST}}/beacon?url={{CALLBACK}}", "https://id.oast.pro", "id.oast.pro")
	want := "https://id.oast.pro/beacon?url=https://id.oast.pro"
	if got != want {
		t.Fatalf("callback replacement mismatch: got %q want %q", got, want)
	}
}

func TestXSSContextClassification(t *testing.T) {
	tests := []struct {
		body, context string
		likely        bool
	}{
		{`<script>const value="DRAGON";</script>`, "script-body", true},
		{`<button onclick="DRAGON">open</button>`, "event-handler-attribute", true},
		{`<div>DRAGON</div>`, "html-text", false},
		{`<a href="DRAGON">link</a>`, "url-attribute", false},
	}
	for _, tc := range tests {
		got, likely := classifyXSSContext(tc.body, "DRAGON")
		if got != tc.context || likely != tc.likely {
			t.Errorf("classifyXSSContext(%q) = (%q,%v), want (%q,%v)", tc.body, got, likely, tc.context, tc.likely)
		}
	}
}

func TestReportWriters(t *testing.T) {
	dir := t.TempDir()
	r := ScanReport{ToolVersion: Version, Targets: []string{"https://example.com"}, Findings: []Finding{{ID: "abc", Mode: ModeXSS, Title: "Example", Evidence: "evidence"}}}
	jsonPath := filepath.Join(dir, "report.json")
	htmlPath := filepath.Join(dir, "report.html")
	sarifPath := filepath.Join(dir, "report.sarif")
	if err := WriteJSON(jsonPath, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(htmlPath, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteSARIF(sarifPath, r); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{jsonPath, htmlPath, sarifPath} {
		if info, err := os.Stat(p); err != nil || info.Size() == 0 {
			t.Fatalf("report missing or empty: %s (%v)", p, err)
		}
	}
	jsonData, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsonData), `"tool_version": "`+Version+`"`) {
		t.Fatalf("JSON report does not contain current tool version %q", Version)
	}
	sarifData, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarifData), `"version": "`+Version+`"`) {
		t.Fatalf("SARIF report does not contain current tool version %q", Version)
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestURLScopeDoesNotAcceptSuffixSpoofing(t *testing.T) {
	s, _ := NewScope([]string{"example.com"})
	u, _ := url.Parse("https://badexample.com")
	if s.AllowsURL(u.String()) {
		t.Fatal("suffix spoof accepted")
	}
}

func TestExtractFormsSkipsBooleanDisabledControls(t *testing.T) {
	page := `<form action="/save"><textarea name="nope" disabled>skip</textarea><textarea name="yes">keep</textarea></form>`
	forms := ExtractForms(page, "https://example.com/")
	if len(forms) != 1 || len(forms[0].Fields) != 1 || forms[0].Fields[0].Name != "yes" {
		t.Fatalf("disabled textarea should be excluded: %+v", forms)
	}
}

func TestRunScanPreservesCustomHeadersOnInjectionRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "DRAGON-CUSTOM-HEADER" && r.Header.Get("X-Engagement") == "approved" {
			_, _ = fmt.Fprint(w, "DRAGON-CUSTOM-HEADER")
			return
		}
		_, _ = fmt.Fprint(w, "not-reflected")
	}))
	defer server.Close()
	payloadFile := writeTemp(t, "custom-header.txt", "DRAGON-CUSTOM-HEADER\n")
	cfg := Config{Target: server.URL + "/?q=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeXSS}, PayloadFiles: map[string]string{"xss": payloadFile}, CustomHeaders: []string{"X-Engagement:approved"}, Forms: false, Concurrency: 1, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 10, NoDiscovery: true}
	report, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range report.Findings {
		if finding.Mode == ModeXSS && strings.Contains(finding.Evidence, "reflected verbatim") {
			return
		}
	}
	t.Fatalf("expected injected request to retain custom header; findings=%+v errors=%v", report.Findings, report.Errors)
}

func TestRunScanRespectsRequestBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.URL.Query().Get("a"))
	}))
	defer server.Close()
	payloadFile := writeTemp(t, "budget.txt", "one\ntwo\nthree\nfour\n")
	cfg := Config{Target: server.URL + "/?a=seed&b=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeXSS}, PayloadFiles: map[string]string{"xss": payloadFile}, Forms: false, Concurrency: 4, RatePerSecond: 25, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 2, NoDiscovery: true}
	report, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.RequestsSent > 2 {
		t.Fatalf("request budget exceeded: %d", report.RequestsSent)
	}
	if report.RequestsSent != 2 {
		t.Fatalf("expected page fetch plus one request, got %d", report.RequestsSent)
	}
}

func TestRedirectOutsideScopeIsBlocked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://outside.example.invalid/", http.StatusFound)
	}))
	defer server.Close()
	scope, err := NewScope([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newHTTPClient(Config{AllowPrivate: true, Timeout: 2 * time.Second, Concurrency: 1}, scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = doRequest(context.Background(), client, newRateGate(100), "127.0.0.1", http.MethodGet, server.URL, nil, "")
	if err == nil || !strings.Contains(err.Error(), "outside authorized scope") {
		t.Fatalf("expected out-of-scope redirect to be blocked, got %v", err)
	}
}

func TestSafeHeaderName(t *testing.T) {
	for _, name := range []string{"User-Agent", "X-Research-ID", "Referer"} {
		if !safeHeaderName(name) {
			t.Errorf("expected safe header %q", name)
		}
	}
	for _, name := range []string{"Host", "Content-Length", "Transfer-Encoding", "X-Test\\r\\nInjected: yes"} {
		if safeHeaderName(name) {
			t.Errorf("unexpectedly accepted unsafe header %q", name)
		}
	}
}

func TestCappedBufferRejectsOversizedOutput(t *testing.T) {
	var b cappedBuffer
	b.max = 4
	if _, err := b.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("5")); err == nil {
		t.Fatal("expected output cap error")
	}
}
