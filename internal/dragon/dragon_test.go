package dragon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

func TestRunScanCorrelatesBlindSSRFCallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callback := r.URL.Query().Get("url")
		if callback != "seed" && strings.HasPrefix(callback, "http://127.0.0.1:") {
			resp, e := http.Get(callback)
			if e == nil {
				_ = resp.Body.Close()
			}
		}
		_, _ = fmt.Fprint(w, "fetch attempted")
	}))
	defer target.Close()
	payloadFile := writeTemp(t, "blind-ssrf.txt", "{{CALLBACK}}\n")
	base := "http://" + addr
	cfg := Config{Target: target.URL + "/fetch?url=seed", AllowedDomains: []string{"127.0.0.1"}, Authorized: true, AllowPrivate: true, Modes: []Mode{ModeBlindSSRF}, PayloadFiles: map[string]string{"blind-ssrf": payloadFile}, Forms: false, Concurrency: 1, RatePerSecond: 20, Timeout: 2 * time.Second, Retries: 0, MaxRequests: 20, NoDiscovery: true, OASTURL: base, OASTListen: addr, OASTWait: 250 * time.Millisecond}
	report, err := RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range report.Findings {
		if f.Mode == ModeBlindSSRF && f.Title == "Out-of-band callback observed" && len(f.OASTEvents) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected correlated OAST finding, got %+v; errors=%v", report.Findings, report.Errors)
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

func TestOASTURLRequiresCleanHTTPBase(t *testing.T) {
	for _, value := range []string{"https://user:pass@callback.example", "https://callback.example/?x=1", "file:///tmp/callback", "https://callback.example/#fragment"} {
		if _, err := NewOASTServer("127.0.0.1:0", value); err == nil {
			t.Errorf("expected invalid OAST base URL to be rejected: %s", value)
		}
	}
	if _, err := NewOASTServer("127.0.0.1:0", "https://callback.example/oast"); err != nil {
		t.Fatalf("valid OAST base path was rejected: %v", err)
	}
}
