package dragon

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type job struct {
	mode      Mode
	url       string
	method    string
	surface   string
	parameter string
	payload   string
	body      string
	headers   map[string]string
	token     string
	callback  string
	needle    string
}

type scanState struct {
	ctx      context.Context
	cfg      Config
	scope    Scope
	client   *http.Client
	gate     *rateGate
	oast     OASTProvider
	payloads map[Mode][]string
	jobs     chan job
	mu       sync.Mutex
	findings []Finding
	errors   []string
	requests atomic.Int64
	skipped  atomic.Int64
	budget   atomic.Int64
	auditMu  sync.Mutex
	audit    *os.File
}

func RunScan(ctx context.Context, cfg Config) (ScanReport, error) {
	return runScanWithOASTFactory(ctx, cfg, func(domain, token string) (OASTProvider, error) {
		return NewInteractshOAST(domain, token)
	})
}

func runScanWithOASTFactory(ctx context.Context, cfg Config, factory OASTFactory) (ScanReport, error) {
	started := time.Now().UTC()
	if !cfg.Authorized {
		return ScanReport{}, fmt.Errorf("authorization required: pass --authorized after confirming permission to test the target")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 5
	}
	if cfg.Concurrency > 50 {
		return ScanReport{}, fmt.Errorf("concurrency above 50 is not permitted")
	}
	if cfg.RatePerSecond <= 0 {
		cfg.RatePerSecond = 2
	}
	if cfg.RatePerSecond > 25 {
		return ScanReport{}, fmt.Errorf("rate limit above 25 requests/second is not permitted")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Timeout > 2*time.Minute {
		return ScanReport{}, fmt.Errorf("timeout above 2 minutes is not permitted")
	}
	if cfg.TimeoutSeconds > 0 {
		cfg.Timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	if cfg.Retries < 0 || cfg.Retries > 3 {
		return ScanReport{}, fmt.Errorf("retries must be between 0 and 3")
	}
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = 500
	}
	if cfg.MaxRequests > 10000 {
		return ScanReport{}, fmt.Errorf("max requests above 10000 is not permitted")
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 3
	}
	if cfg.MaxDepth > 5 {
		return ScanReport{}, fmt.Errorf("discovery depth above 5 is not permitted")
	}
	if cfg.DiscoveryTimeout <= 0 {
		cfg.DiscoveryTimeout = 45 * time.Second
	}
	if cfg.DiscoveryTimeoutSec > 0 {
		cfg.DiscoveryTimeout = time.Duration(cfg.DiscoveryTimeoutSec) * time.Second
	}
	if cfg.OASTCollectionWindow <= 0 {
		cfg.OASTCollectionWindow = oastCollectionWindow
	}
	if len(cfg.Modes) == 0 {
		return ScanReport{}, fmt.Errorf("select at least one --mode")
	}
	for _, m := range cfg.Modes {
		if !validMode(m) {
			return ScanReport{}, fmt.Errorf("unsupported mode %q", m)
		}
	}
	scope, err := NewScope(cfg.AllowedDomains)
	if err != nil {
		return ScanReport{}, err
	}
	targets, seeds, discoveryWarnings, err := LoadTargets(cfg, scope)
	if err != nil {
		return ScanReport{}, err
	}
	payloads, err := loadPayloads(cfg)
	if err != nil {
		return ScanReport{}, err
	}
	needsOAST := false
	for _, m := range cfg.Modes {
		for _, p := range payloads[m] {
			if hasCallbackPlaceholder(p) {
				needsOAST = true
			}
		}
	}
	if needsOAST {
		domain, e := ValidateOASTDomain(cfg.OASTDomain)
		if e != nil {
			return ScanReport{}, e
		}
		cfg.OASTDomain = domain
	}
	client, err := newHTTPClient(cfg, scope)
	if err != nil {
		return ScanReport{}, err
	}
	state := &scanState{ctx: ctx, cfg: cfg, scope: scope, client: client, gate: newRateGate(cfg.RatePerSecond), payloads: payloads, jobs: make(chan job, cfg.Concurrency*4)}
	for _, warning := range discoveryWarnings {
		state.addError(warning)
	}
	if cfg.AuditLog != "" {
		state.audit, err = os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return ScanReport{}, fmt.Errorf("open audit log: %w", err)
		}
		defer state.audit.Close()
	}
	if needsOAST {
		if factory == nil {
			return ScanReport{}, fmt.Errorf("Interactsh OAST provider is not configured")
		}
		state.oast, err = factory(cfg.OASTDomain, cfg.OASTToken)
		if err != nil {
			return ScanReport{}, err
		}
		defer func() { _ = state.oast.Close() }()
	}

	workers := cfg.Concurrency
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range state.jobs {
				state.runJob(ctx, j)
			}
		}()
	}

	// Fetch each in-scope page once to discover common HTML forms. This is read-only GET.
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if !state.reserve() {
			state.addError("request budget exhausted while fetching pages")
			break
		}
		requestCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		resp, e := doRequest(requestCtx, state.client, state.gate, hostOf(target), http.MethodGet, target, customHeaders(cfg.CustomHeaders), "")
		cancel()
		state.requests.Add(1)
		state.auditEntry(AuditEntry{Time: time.Now().UTC(), Method: "GET", URL: target, Surface: "discovery-fetch", StatusCode: resp.Status, Error: errorString(e), Excerpt: excerpt(resp.Body, 250)})
		if e != nil {
			state.addError(fmt.Sprintf("fetch %s: %v", target, e))
			continue
		}
		if cfg.Forms {
			for _, form := range ExtractForms(resp.Body, target) {
				if !scope.AllowsURL(form.Action) {
					state.skipped.Add(1)
					continue
				}
				defaults := url.Values{}
				for _, field := range form.Fields {
					defaults.Set(field.Name, field.Value)
				}
				for _, field := range form.Fields {
					state.enqueuePoint(form.Action, form.Method, "form", field.Name, field.Value, nil, defaults.Encode())
				}
			}
		}
		state.enqueueQueryPoints(target)
		for _, h := range cfg.TestHeaders {
			h = strings.TrimSpace(h)
			if safeHeaderName(h) {
				state.enqueuePoint(target, "GET", "header", h, "", map[string]string{h: ""}, "")
			} else {
				state.addError("ignored unsafe header name: " + h)
			}
		}
		if cfg.BodyTemplateFile != "" {
			state.enqueueJSONTemplate(target)
		}
	}

	close(state.jobs)
	wg.Wait()
	if state.oast != nil && cfg.OASTCollectionWindow > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(cfg.OASTCollectionWindow):
		}
	}
	state.attachOASTEvents()

	finished := time.Now().UTC()
	commit := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range bi.Settings {
			if setting.Key == "vcs.revision" {
				commit = setting.Value
			}
		}
	}
	digests := map[string]string{}
	for mode, values := range payloads {
		sum := sha256.Sum256([]byte(strings.Join(values, "\n")))
		digests[string(mode)] = hex.EncodeToString(sum[:])
	}
	report := ScanReport{ToolVersion: Version, GoVersion: runtime.Version(), GitCommit: commit, StartedAt: started, FinishedAt: finished, DurationMS: finished.Sub(started).Milliseconds(), Modes: cfg.Modes, Targets: targets, SeedTargets: seeds, Scope: scope.Domains(), PayloadSHA256: digests, RequestsSent: state.requests.Load(), Skipped: state.skipped.Load(), Errors: state.getErrors(), Findings: state.getFindings(), Config: ReportConfig{Concurrency: cfg.Concurrency, RatePerSecond: cfg.RatePerSecond, TimeoutSeconds: int(cfg.Timeout.Seconds()), MaxRequests: cfg.MaxRequests, WAFCheck: cfg.WAFCheck, Retries: cfg.Retries, MaxDepth: cfg.MaxDepth, NoRedirect: cfg.NoRedirect, OASTServer: cfg.OASTDomain, TestHeaders: append([]string(nil), cfg.TestHeaders...)}}
	return report, nil
}

func (s *scanState) reserve() bool {
	for {
		n := s.budget.Load()
		if n >= s.cfg.MaxRequests {
			return false
		}
		if s.budget.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
func (s *scanState) addError(v string) { s.mu.Lock(); s.errors = append(s.errors, v); s.mu.Unlock() }
func (s *scanState) getErrors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.errors...)
}
func (s *scanState) getFindings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Finding(nil), s.findings...)
}
func (s *scanState) addFinding(f Finding) {
	s.mu.Lock()
	s.findings = append(s.findings, f)
	s.mu.Unlock()
}

func (s *scanState) enqueueQueryPoints(target string) {
	u, err := url.Parse(target)
	if err != nil {
		return
	}
	q := u.Query()
	for name, vals := range q {
		initial := ""
		if len(vals) > 0 {
			initial = vals[0]
		}
		s.enqueuePoint(target, "GET", "query", name, initial, nil, "")
	}
}

func (s *scanState) enqueuePoint(rawURL, method, surface, name, initial string, baseHeaders map[string]string, baseBody string) {
	for _, mode := range s.cfg.Modes {
		for _, payload := range s.payloads[mode] {
			j := job{mode: mode, url: rawURL, method: method, surface: surface, parameter: name, payload: payload, body: baseBody, headers: map[string]string{}, needle: payload}
			for k, v := range customHeaders(s.cfg.CustomHeaders) {
				j.headers[k] = v
			}
			for k, v := range baseHeaders {
				j.headers[k] = v
			}
			if hasCallbackPlaceholder(payload) {
				if s.oast == nil {
					s.addError("callback template requires --oast-domain")
					continue
				}
				tok, cb, cbHost, err := s.oast.Register(mode)
				if err != nil {
					s.addError(err.Error())
					continue
				}
				j.token, j.callback = tok, cb
				j.payload = replaceCallbackPlaceholders(payload, cb, cbHost)
				j.needle = cb
				setCallbackMeta(s, tok, callbackMeta{mode: mode, url: rawURL, method: method, surface: surface, parameter: name, payload: j.payload, callback: cb})
			}
			switch surface {
			case "query":
				u, err := url.Parse(rawURL)
				if err != nil {
					continue
				}
				q := u.Query()
				q.Set(name, j.payload)
				u.RawQuery = q.Encode()
				j.url = u.String()
			case "form":
				values, _ := url.ParseQuery(baseBody)
				if values == nil {
					values = url.Values{}
				}
				values.Set(name, j.payload)
				if strings.EqualFold(method, "GET") {
					j.body = ""
					u, err := url.Parse(rawURL)
					if err != nil {
						continue
					}
					q := u.Query()
					for k, vs := range values {
						q[k] = vs
					}
					u.RawQuery = q.Encode()
					j.url = u.String()
				} else {
					j.body = values.Encode()
					j.headers["Content-Type"] = "application/x-www-form-urlencoded"
				}
			case "header":
				j.headers[name] = j.payload
			case "json":
				j.body = replaceJSONPlaceholder(baseBody, j.payload)
				j.headers["Content-Type"] = s.cfg.BodyContentType
			}
			select {
			case s.jobs <- j:
			case <-s.ctx.Done():
				s.skipped.Add(1)
				return
			}
		}
	}
}

func (s *scanState) enqueueJSONTemplate(target string) {
	info, err := os.Stat(s.cfg.BodyTemplateFile)
	if err != nil {
		s.addError("stat body template: " + err.Error())
		return
	}
	if info.Size() > 256*1024 {
		s.addError("body template exceeds 256 KiB safety limit")
		return
	}
	b, err := os.ReadFile(s.cfg.BodyTemplateFile)
	if err != nil {
		s.addError("read body template: " + err.Error())
		return
	}
	if !strings.Contains(string(b), "{{FUZZ}}") {
		s.addError("body template must contain {{FUZZ}}")
		return
	}
	for _, mode := range s.cfg.Modes {
		for _, p := range s.payloads[mode] {
			j := job{mode: mode, url: target, method: "POST", surface: "json-body", parameter: "{{FUZZ}}", payload: p, body: replaceJSONPlaceholder(string(b), p), headers: customHeaders(s.cfg.CustomHeaders), needle: p}
			if j.headers == nil {
				j.headers = map[string]string{}
			}
			if j.headers["Content-Type"] == "" {
				j.headers["Content-Type"] = "application/json"
			}
			if hasCallbackPlaceholder(p) {
				if s.oast == nil {
					s.addError("callback template requires --oast-domain")
					continue
				}
				tok, cb, cbHost, e := s.oast.Register(mode)
				if e != nil {
					s.addError(e.Error())
					continue
				}
				j.token, j.callback = tok, cb
				j.payload = replaceCallbackPlaceholders(p, cb, cbHost)
				j.body = replaceJSONPlaceholder(string(b), j.payload)
				j.needle = cb
				setCallbackMeta(s, tok, callbackMeta{mode: mode, url: target, method: "POST", surface: "json-body", parameter: "{{FUZZ}}", payload: j.payload, callback: cb})
			}
			select {
			case s.jobs <- j:
			case <-s.ctx.Done():
				s.skipped.Add(1)
				return
			}
		}
	}
}

func replaceJSONPlaceholder(template, value string) string {
	quoted, _ := json.Marshal(value)
	return strings.ReplaceAll(strings.ReplaceAll(template, `"{{FUZZ}}"`, string(quoted)), "{{FUZZ}}", value)
}

func (s *scanState) runJob(ctx context.Context, j job) {
	if !s.scope.AllowsURL(j.url) {
		s.skipped.Add(1)
		return
	}
	if j.method == "" {
		j.method = "GET"
	}
	var resp responseData
	var err error
	for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
		if !s.reserve() {
			s.skipped.Add(1)
			return
		}
		requestCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
		resp, err = doRequest(requestCtx, s.client, s.gate, hostOf(j.url), j.method, j.url, j.headers, j.body)
		cancel()
		s.requests.Add(1)
		if err == nil {
			break
		}
		if attempt < s.cfg.Retries {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
	}
	evidence := ""
	if err != nil {
		evidence = "Request failed: " + err.Error()
		s.auditEntry(AuditEntry{Time: time.Now().UTC(), Method: j.method, URL: j.url, Surface: j.surface, Parameter: j.parameter, Mode: j.mode, Payload: j.payload, Error: err.Error()})
		return
	}
	body := resp.Body
	if j.needle != "" && strings.Contains(body, j.needle) {
		evidence = "Injected value was reflected verbatim in the response. This is reflection evidence, not proof of browser execution."
	}
	if s.cfg.WAFCheck && (resp.Status == http.StatusForbidden || resp.Status == http.StatusNotAcceptable || resp.Status == http.StatusTooManyRequests) {
		s.addFinding(Finding{ID: newID(), Mode: j.mode, Title: "Possible WAF or edge-filter response", Severity: "info", Confidence: "low", TargetURL: j.url, Method: j.method, Surface: j.surface, Parameter: j.parameter, Payload: j.payload, StatusCode: resp.Status, Evidence: "The endpoint returned a status commonly associated with filtering or rate limiting. This is an observation only; Dragon does not attempt to evade the control.", Response: excerpt(body, 500), ObservedAt: time.Now().UTC()})
	}
	if evidence != "" && (j.mode == ModeXSS || j.mode == ModeSSRF) {
		severity, confidence := "info", "low"
		title := "User-supplied test value reflected"
		finding := Finding{ID: newID(), Mode: j.mode, Title: title, Severity: severity, Confidence: confidence, TargetURL: j.url, Method: j.method, Surface: j.surface, Parameter: j.parameter, Payload: j.payload, CallbackURL: j.callback, StatusCode: resp.Status, Evidence: evidence, Response: excerpt(body, 1000), ObservedAt: time.Now().UTC()}
		if j.mode == ModeXSS {
			ctxName, likely := classifyXSSContext(body, j.needle)
			finding.Title = "Potential reflected XSS input (browser execution unverified)"
			finding.XSSContext = ctxName
			finding.VerificationStatus = "potential-reflection"
			if likely {
				finding.Title = "Likely reflected XSS sink (browser execution unverified)"
				finding.Severity = "medium"
				finding.Confidence = "medium"
				finding.VerificationStatus = "likely-executable-context"
			}
			finding.Evidence += " Context analysis: " + ctxName + ". Dragon did not execute JavaScript in a browser; do not mark this as Confirmed XSS without browser proof."
		}
		if j.mode == ModeSSRF {
			finding.Title = "SSRF test value reflected (server-side fetch unverified)"
			finding.VerificationStatus = "reflection-only-server-side-fetch-unverified"
		}
		s.addFinding(finding)
	}
	s.auditEntry(AuditEntry{Time: time.Now().UTC(), Method: j.method, URL: j.url, Surface: j.surface, Parameter: j.parameter, Mode: j.mode, Payload: j.payload, StatusCode: resp.Status, Excerpt: excerpt(body, 500)})
}

func (s *scanState) attachOASTEvents() {
	if s.oast == nil {
		return
	}
	for token, meta := range callbackRegistrySnapshot(s) {
		events := s.oast.Events(token)
		if len(events) == 0 {
			continue
		}
		for _, ev := range events {
			title := "Correlated Interactsh out-of-band interaction observed"
			severity := severityFor(meta.mode)
			confidence := "high"
			verification := "out-of-band interaction observed; validate impact and input path manually"
			switch meta.mode {
			case ModeBlindXSS:
				title = "Blind XSS callback observed (browser JavaScript execution not independently confirmed)"
				severity, confidence = "medium", "medium"
			case ModeSSRF:
				title = "SSRF out-of-band interaction observed"
			case ModeBlindSSRF:
				title = "Blind SSRF out-of-band interaction observed"
			case ModeCMDI:
				title = "Command-injection callback observed (server-side command execution requires validation)"
				severity, confidence = "high", "medium"
			}
			evidence := fmt.Sprintf("Interactsh correlated a %s interaction from %s. This confirms an out-of-band interaction with the unique per-test token, not by itself the complete vulnerability impact.", ev.Protocol, ev.RemoteIP)
			if ev.RequestExcerpt != "" {
				evidence += " Request: " + excerpt(ev.RequestExcerpt, 300)
			}
			s.addFinding(Finding{ID: newID(), Mode: meta.mode, Title: title, Severity: severity, Confidence: confidence, TargetURL: meta.url, Method: meta.method, Surface: meta.surface, Parameter: meta.parameter, Payload: meta.payload, CallbackURL: meta.callback, Evidence: evidence, VerificationStatus: verification, ObservedAt: ev.Time, OASTEvents: []OASTEvent{ev}})
		}
	}
}

type callbackMeta struct {
	mode                                               Mode
	url, method, surface, parameter, payload, callback string
}

var callbackMaps sync.Map // *scanState -> map[token]callbackMeta
func setCallbackMeta(s *scanState, token string, m callbackMeta) {
	v, _ := callbackMaps.LoadOrStore(s, &sync.Map{})
	v.(*sync.Map).Store(token, m)
}
func callbackRegistrySnapshot(s *scanState) map[string]callbackMeta {
	out := map[string]callbackMeta{}
	v, ok := callbackMaps.Load(s)
	if !ok {
		return out
	}
	v.(*sync.Map).Range(func(k, v any) bool { out[k.(string)] = v.(callbackMeta); return true })
	callbackMaps.Delete(s)
	return out
}

func (s *scanState) auditEntry(e AuditEntry) {
	if s.audit == nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_ = json.NewEncoder(s.audit).Encode(e)
}

func loadPayloads(cfg Config) (map[Mode][]string, error) {
	out := map[Mode][]string{}
	for _, mode := range cfg.Modes {
		path := cfg.PayloadFiles[string(mode)]
		if path == "" {
			path = cfg.CommonPayloadFile
		}
		if path != "" {
			f, err := os.Open(path)
			if err != nil {
				return nil, fmt.Errorf("open %s payload file: %w", mode, err)
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 4096), 16*1024)
			for sc.Scan() {
				v := strings.TrimSpace(sc.Text())
				if v != "" && !strings.HasPrefix(v, "#") {
					if len(v) > 16*1024 {
						_ = f.Close()
						return nil, fmt.Errorf("%s payload exceeds 16 KiB safety limit", mode)
					}
					out[mode] = append(out[mode], v)
					if len(out[mode]) > 500 {
						_ = f.Close()
						return nil, fmt.Errorf("%s payload file exceeds 500 entries", mode)
					}
				}
			}
			e := sc.Err()
			_ = f.Close()
			if e != nil {
				return nil, e
			}
		}
		if len(out[mode]) == 0 && mode == ModeXSS {
			out[mode] = []string{"DRAGON-XSS-REFLECTION-CHECK"}
		}
		if len(out[mode]) == 0 {
			return nil, fmt.Errorf("no payloads supplied for mode %s (use the matching --payload-* file)", mode)
		}
		if mode == ModeBlindXSS || mode == ModeBlindSSRF || mode == ModeCMDI {
			for _, p := range out[mode] {
				if !hasCallbackPlaceholder(p) {
					return nil, fmt.Errorf("%s payloads must contain {{CALLBACK}} or {{CALLBACK_HOST}}", mode)
				}
			}
		}
	}
	return out, nil
}

func hasCallbackPlaceholder(payload string) bool {
	return strings.Contains(payload, "{{CALLBACK}}") || strings.Contains(payload, "{{CALLBACK_HOST}}")
}

func replaceCallbackPlaceholders(payload, callbackURL, callbackHost string) string {
	payload = strings.ReplaceAll(payload, "{{CALLBACK}}", callbackURL)
	return strings.ReplaceAll(payload, "{{CALLBACK_HOST}}", callbackHost)
}

var eventHandlerAttributeTail = regexp.MustCompile(`(?i)\bon[a-z]+\s*=\s*["']?[^"']*$`)

// classifyXSSContext is a conservative response-context heuristic. It never
// claims JavaScript execution; browser verification is still required.
func classifyXSSContext(body, needle string) (string, bool) {
	idx := strings.Index(body, needle)
	if idx < 0 {
		return "not-reflected", false
	}
	prefix := strings.ToLower(body[:idx])
	lastScriptOpen := strings.LastIndex(prefix, "<script")
	lastScriptClose := strings.LastIndex(prefix, "</script")
	if lastScriptOpen > lastScriptClose {
		return "script-body", true
	}
	lastTagOpen := strings.LastIndex(prefix, "<")
	lastTagClose := strings.LastIndex(prefix, ">")
	if lastTagOpen > lastTagClose {
		tagTail := prefix[lastTagOpen:]
		if eventHandlerAttributeTail.MatchString(tagTail) {
			return "event-handler-attribute", true
		}
		if strings.Contains(tagTail, "href=") || strings.Contains(tagTail, "src=") || strings.Contains(tagTail, "action=") {
			return "url-attribute", false
		}
		return "html-attribute", false
	}
	return "html-text", false
}

func validMode(m Mode) bool {
	for _, v := range AllModes {
		if m == v {
			return true
		}
	}
	return false
}
func containsMode(ms []Mode, m Mode) bool {
	for _, v := range ms {
		if v == m {
			return true
		}
	}
	return false
}
func customHeaders(items []string) map[string]string {
	out := map[string]string{}
	for _, item := range items {
		p := strings.SplitN(item, ":", 2)
		if len(p) == 2 && safeHeaderName(strings.TrimSpace(p[0])) {
			out[strings.TrimSpace(p[0])] = strings.TrimSpace(p[1])
		}
	}
	return out
}
func safeHeaderName(n string) bool {
	n = strings.TrimSpace(n)
	if n == "" {
		return false
	}
	lower := strings.ToLower(n)
	for _, v := range []string{"host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "proxy-connection", "upgrade", "te", "trailer"} {
		if lower == v || strings.HasPrefix(lower, "proxy-") {
			return false
		}
	}
	for _, r := range n {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		if strings.ContainsRune("!#$%&'*+-.^_`|~", r) {
			continue
		}
		return false
	}
	return true
}
func hostOf(raw string) string {
	u, e := url.Parse(raw)
	if e != nil {
		return ""
	}
	return u.Hostname()
}
func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
func errorString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
func newID() string { b := make([]byte, 8); _, _ = rand.Read(b); return hex.EncodeToString(b) }
func severityFor(m Mode) string {
	if m == ModeCMDI {
		return "high"
	}
	if m == ModeBlindXSS || m == ModeBlindSSRF || m == ModeSSRF {
		return "high"
	}
	return "medium"
}
