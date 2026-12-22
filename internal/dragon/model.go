package dragon

import "time"

var Version = "1.1.0"

type Mode string

const (
	ModeXSS       Mode = "xss"
	ModeBlindXSS  Mode = "blind-xss"
	ModeSSRF      Mode = "ssrf"
	ModeBlindSSRF Mode = "blind-ssrf"
	ModeCMDI      Mode = "cmdi"
)

var AllModes = []Mode{ModeXSS, ModeBlindXSS, ModeSSRF, ModeBlindSSRF, ModeCMDI}

type Config struct {
	Target               string            `json:"target,omitempty"`
	TargetsFile          string            `json:"targets_file,omitempty"`
	Domain               string            `json:"domain,omitempty"`
	AllowedDomains       []string          `json:"allowed_domains"`
	Authorized           bool              `json:"authorized"`
	AllowPrivate         bool              `json:"allow_private_targets,omitempty"`
	Modes                []Mode            `json:"modes"`
	PayloadFiles         map[string]string `json:"payload_files,omitempty"`
	CommonPayloadFile    string            `json:"payload_file,omitempty"`
	TestHeaders          []string          `json:"test_headers,omitempty"`
	CustomHeaders        []string          `json:"headers,omitempty"`
	BodyTemplateFile     string            `json:"body_template,omitempty"`
	BodyContentType      string            `json:"body_content_type,omitempty"`
	Forms                bool              `json:"forms"`
	Concurrency          int               `json:"concurrency"`
	RatePerSecond        float64           `json:"rate_limit"`
	Timeout              time.Duration     `json:"-"`
	TimeoutSeconds       int               `json:"timeout_seconds,omitempty"`
	Retries              int               `json:"retries"`
	MaxRequests          int64             `json:"max_requests"`
	MaxDepth             int               `json:"max_depth"`
	Proxy                string            `json:"proxy,omitempty"`
	InsecureTLS          bool              `json:"insecure_tls,omitempty"`
	NoRedirect           bool              `json:"no_redirect,omitempty"`
	KatanaBin            string            `json:"katana_bin,omitempty"`
	URLFinderBin         string            `json:"urlfinder_bin,omitempty"`
	NoDiscovery          bool              `json:"no_discovery,omitempty"`
	DiscoveryTimeout     time.Duration     `json:"-"`
	DiscoveryTimeoutSec  int               `json:"discovery_timeout_seconds,omitempty"`
	OASTDomain           string            `json:"oast_domain,omitempty"`
	OASTToken            string            `json:"oast_token,omitempty"`
	OASTCollectionWindow time.Duration     `json:"-"`
	WAFCheck             bool              `json:"waf_check,omitempty"`
	Output               string            `json:"output,omitempty"`
	HTML                 string            `json:"html,omitempty"`
	SARIF                string            `json:"sarif,omitempty"`
	AuditLog             string            `json:"audit_log,omitempty"`
	ConfigFile           string            `json:"-"`
}

type ScanReport struct {
	ToolVersion   string            `json:"tool_version"`
	GoVersion     string            `json:"go_version"`
	GitCommit     string            `json:"git_commit,omitempty"`
	StartedAt     time.Time         `json:"started_at"`
	FinishedAt    time.Time         `json:"finished_at"`
	DurationMS    int64             `json:"duration_ms"`
	Modes         []Mode            `json:"modes"`
	Targets       []string          `json:"targets"`
	SeedTargets   []string          `json:"seed_targets"`
	Scope         []string          `json:"scope"`
	PayloadSHA256 map[string]string `json:"payload_sha256,omitempty"`
	RequestsSent  int64             `json:"requests_sent"`
	Skipped       int64             `json:"skipped"`
	Errors        []string          `json:"errors,omitempty"`
	Findings      []Finding         `json:"findings"`
	Config        ReportConfig      `json:"config"`
}

type ReportConfig struct {
	Concurrency    int      `json:"concurrency"`
	RatePerSecond  float64  `json:"rate_per_second"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	MaxRequests    int64    `json:"max_requests"`
	WAFCheck       bool     `json:"waf_compatibility_check"`
	Retries        int      `json:"retries"`
	MaxDepth       int      `json:"discovery_depth"`
	NoRedirect     bool     `json:"no_redirect"`
	OASTServer     string   `json:"oast_server,omitempty"`
	TestHeaders    []string `json:"test_headers,omitempty"`
}

type Finding struct {
	ID                 string      `json:"id"`
	Mode               Mode        `json:"mode"`
	Title              string      `json:"title"`
	Severity           string      `json:"severity"`
	Confidence         string      `json:"confidence"`
	TargetURL          string      `json:"target_url"`
	Method             string      `json:"method"`
	Surface            string      `json:"surface"`
	Parameter          string      `json:"parameter,omitempty"`
	Payload            string      `json:"payload,omitempty"`
	CallbackURL        string      `json:"callback_url,omitempty"`
	StatusCode         int         `json:"status_code,omitempty"`
	Evidence           string      `json:"evidence"`
	Response           string      `json:"response_excerpt,omitempty"`
	VerificationStatus string      `json:"verification_status,omitempty"`
	XSSContext         string      `json:"xss_context,omitempty"`
	ObservedAt         time.Time   `json:"observed_at"`
	OASTEvents         []OASTEvent `json:"oast_events,omitempty"`
}

type OASTEvent struct {
	Token          string    `json:"token"`
	Time           time.Time `json:"time"`
	Method         string    `json:"method,omitempty"`
	Protocol       string    `json:"protocol"`
	RemoteIP       string    `json:"remote_ip,omitempty"`
	RequestExcerpt string    `json:"request_excerpt,omitempty"`
}

type AuditEntry struct {
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	Surface    string    `json:"surface"`
	Parameter  string    `json:"parameter,omitempty"`
	Mode       Mode      `json:"mode"`
	Payload    string    `json:"payload,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
	Error      string    `json:"error,omitempty"`
	Excerpt    string    `json:"response_excerpt,omitempty"`
}
