package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Th3BlackHol3/dragon/internal/dragon"
)

//go:embed banner.txt
var bannerTemplate string

var (
	version = dragon.Version
	commit  = "dev"
	builtAt = "unknown"
)

func main() {
	printBanner()
	if len(os.Args) < 2 {
		printHelp()
		return
	}
	switch os.Args[1] {
	case "help", "-h", "--help":
		printHelp()
		return
	case "version", "--version":
		fmt.Printf("Dragon %s\ncommit: %s\nbuilt: %s\nGo: %s\n", version, commit, builtAt, runtime.Version())
		return
	case "scan":
		if err := runScan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "[ERROR]", err)
			os.Exit(2)
		}
	case "interactive":
		if err := interactive(); err != nil {
			fmt.Fprintln(os.Stderr, "[ERROR]", err)
			os.Exit(2)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printHelp()
		os.Exit(2)
	}
}

func renderBanner() string {
	return strings.ReplaceAll(bannerTemplate, "{{VERSION}}", strings.TrimPrefix(version, "v"))
}

func printBanner() {
	fmt.Print(renderBanner())
}

func printHelp() {
	fmt.Printf(`Dragon — Go-based web input security tester
Version: %s

Usage:
  dragon scan [flags]
  dragon interactive
  dragon version

Required safety controls:
  --authorized                 Confirm you are authorized to test the target
  --allow-domain example.com   Exact domain and its subdomains allowed by scope

Target selection (choose one or more):
  --target https://example.com/page?id=1
  --urls targets.txt
  --domain example.com         Runs Katana and URLFinder when installed

Modes: xss,blind-xss,ssrf,blind-ssrf,cmdi (comma-separated; or all)
  Use --mode xss,ssrf to run reflected XSS and SSRF checks in one scan.
Payload files:
  --payload-xss xss.txt
  --payload-blind-xss blind-xss.txt
  --payload-ssrf ssrf.txt
  --payload-blind-ssrf blind-ssrf.txt
  --payload-cmdi cmdi.txt

Common options:
  --concurrency 5 --rate-limit 2 --timeout 10s --retries 1 --max-requests 500
  --test-headers User-Agent,Referer --body-template body.json
  --oast-domain oast.pro [--oast-token <token>]
  --waf-check --proxy http://127.0.0.1:8080 --no-redirect
  --output dragon-report.json --html dragon-report.html --sarif dragon.sarif
  --audit-log dragon-audit.jsonl --config dragon.json

Interactsh OAST:
  • Provide only the Interactsh server domain with --oast-domain (e.g. oast.pro).
  • Dragon registers a client session, generates unique callback hostnames, polls
    Interactsh, and correlates DNS/HTTP/SMTP interactions automatically.
  • No local callback listener, public callback URL, or user-configured wait flag is needed.
  • Callback payload templates must contain {{CALLBACK}} or {{CALLBACK_HOST}}.

Important:
  • Dragon sends requests only to in-scope URLs. Redirects are scope-checked.
  • Private/loopback destinations are blocked unless --allow-private-targets is set.
  • Dragon does not execute shell commands locally and does not generate exploit payloads.
  • WAF check only records possible filtering responses; it does not attempt evasion.
`, version)
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var cfg dragon.Config
	var modes, allow, headers, testHeaders string
	var timeout, discoveryTimeout time.Duration
	var payloadXSS, payloadBlindXSS, payloadSSRF, payloadBlindSSRF, payloadCMDI string
	var authorized, allowPrivate, forms, waf, noDiscovery, insecure, noRedirect bool
	var output, htmlOut, sarif, audit string
	var configPath string
	fs.StringVar(&cfg.Target, "target", "", "Single target URL")
	fs.StringVar(&cfg.TargetsFile, "urls", "", "File containing target URLs")
	fs.StringVar(&cfg.Domain, "domain", "", "Domain for discovery")
	fs.StringVar(&modes, "mode", "", "Comma-separated modes: xss,blind-xss,ssrf,blind-ssrf,cmdi,all")
	fs.StringVar(&allow, "allow-domain", "", "Required allowlist domains (comma-separated; subdomains are included)")
	fs.BoolVar(&authorized, "authorized", false, "Confirm authorization to test targets")
	fs.BoolVar(&allowPrivate, "allow-private-targets", false, "Allow private/loopback target IPs (authorized internal testing only)")
	fs.StringVar(&payloadXSS, "payload-xss", "", "XSS payload file")
	fs.StringVar(&payloadBlindXSS, "payload-blind-xss", "", "Blind XSS payload file; use {{CALLBACK}} or {{CALLBACK_HOST}}")
	fs.StringVar(&payloadSSRF, "payload-ssrf", "", "SSRF payload file; callback placeholders supported")
	fs.StringVar(&payloadBlindSSRF, "payload-blind-ssrf", "", "Blind SSRF payload file; use {{CALLBACK}} or {{CALLBACK_HOST}}")
	fs.StringVar(&payloadCMDI, "payload-cmdi", "", "Command-injection test payload file; use {{CALLBACK}} or {{CALLBACK_HOST}}; user-supplied only")
	fs.StringVar(&cfg.CommonPayloadFile, "payload-file", "", "Fallback payload file for selected modes")
	fs.StringVar(&headers, "headers", "", "Custom request headers, Name:Value; separated by semicolons")
	fs.StringVar(&testHeaders, "test-headers", "", "Header names to test (comma-separated)")
	fs.StringVar(&cfg.BodyTemplateFile, "body-template", "", "Body template file containing {{FUZZ}} (JSON/XML/text)")
	fs.StringVar(&cfg.BodyContentType, "body-content-type", "application/json", "Content-Type for --body-template")
	fs.BoolVar(&forms, "forms", true, "Discover and test common HTML forms")
	fs.BoolVar(&waf, "waf-check", false, "Record possible WAF/filtering response codes; no evasion")
	fs.IntVar(&cfg.Concurrency, "concurrency", 5, "Concurrent workers (1-50)")
	fs.Float64Var(&cfg.RatePerSecond, "rate-limit", 2, "Requests per second (maximum 25)")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Per-request timeout")
	fs.IntVar(&cfg.Retries, "retries", 1, "Retries for network failures (0-3)")
	fs.Int64Var(&cfg.MaxRequests, "max-requests", 500, "Maximum total HTTP requests (including discovery fetches)")
	fs.IntVar(&cfg.MaxDepth, "depth", 3, "Katana crawl depth (1-5)")
	fs.DurationVar(&discoveryTimeout, "discovery-timeout", 45*time.Second, "Timeout for each discovery tool")
	fs.StringVar(&cfg.KatanaBin, "katana-bin", "katana", "Katana executable path")
	fs.StringVar(&cfg.URLFinderBin, "urlfinder-bin", "urlfinder", "URLFinder executable path")
	fs.BoolVar(&noDiscovery, "no-discovery", false, "Do not invoke Katana or URLFinder")
	fs.StringVar(&cfg.Proxy, "proxy", "", "HTTP(S) proxy URL")
	fs.BoolVar(&insecure, "insecure-tls", false, "Skip TLS certificate verification (not recommended)")
	fs.BoolVar(&noRedirect, "no-redirect", false, "Do not follow redirects")
	fs.StringVar(&cfg.OASTDomain, "oast-domain", "", "Interactsh server domain (e.g. oast.pro); used for automatic callback registration and polling")
	fs.StringVar(&cfg.OASTToken, "oast-token", "", "Optional authentication token for a protected self-hosted Interactsh server")
	fs.StringVar(&output, "output", "dragon-report.json", "JSON report path")
	fs.StringVar(&htmlOut, "html", "dragon-report.html", "HTML report path")
	fs.StringVar(&sarif, "sarif", "", "Optional SARIF report path")
	fs.StringVar(&audit, "audit-log", "", "Optional JSONL audit log path")
	fs.StringVar(&configPath, "config", "", "Optional JSON config file (flags override config values)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	flagCfg := cfg
	if configPath != "" {
		loaded, err := dragon.LoadJSONConfig(configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	} else {
		cfg = flagCfg
	}
	if explicit["target"] {
		cfg.Target = flagCfg.Target
	}
	if explicit["urls"] {
		cfg.TargetsFile = flagCfg.TargetsFile
	}
	if explicit["domain"] {
		cfg.Domain = flagCfg.Domain
	}
	if explicit["mode"] {
		cfg.Modes = parseModes(modes)
	}
	if explicit["allow-domain"] {
		cfg.AllowedDomains = append(cfg.AllowedDomains, splitCSV(allow)...)
	}
	cfg.Authorized = authorized // CLI acknowledgement is deliberately required; config cannot pre-authorize.
	if explicit["allow-private-targets"] {
		cfg.AllowPrivate = allowPrivate
	}
	if explicit["payload-file"] {
		cfg.CommonPayloadFile = flagCfg.CommonPayloadFile
	}
	if cfg.PayloadFiles == nil {
		cfg.PayloadFiles = map[string]string{}
	}
	for mode, path := range map[string]string{"xss": payloadXSS, "blind-xss": payloadBlindXSS, "ssrf": payloadSSRF, "blind-ssrf": payloadBlindSSRF, "cmdi": payloadCMDI} {
		flagName := "payload-" + mode
		if explicit[flagName] && path != "" {
			cfg.PayloadFiles[mode] = path
		}
	}
	if explicit["headers"] {
		cfg.CustomHeaders = parseHeaders(headers)
	}
	if explicit["test-headers"] {
		cfg.TestHeaders = splitCSV(testHeaders)
	}
	if explicit["body-template"] {
		cfg.BodyTemplateFile = flagCfg.BodyTemplateFile
	}
	if explicit["body-content-type"] {
		cfg.BodyContentType = flagCfg.BodyContentType
	}
	if explicit["forms"] {
		cfg.Forms = forms
	} else if configPath == "" {
		cfg.Forms = forms
	}
	if explicit["waf-check"] {
		cfg.WAFCheck = waf
	}
	if explicit["concurrency"] {
		cfg.Concurrency = flagCfg.Concurrency
	}
	if explicit["rate-limit"] {
		cfg.RatePerSecond = flagCfg.RatePerSecond
	}
	if explicit["timeout"] {
		cfg.Timeout = timeout
	}
	if explicit["retries"] {
		cfg.Retries = flagCfg.Retries
	}
	if explicit["max-requests"] {
		cfg.MaxRequests = flagCfg.MaxRequests
	}
	if explicit["depth"] {
		cfg.MaxDepth = flagCfg.MaxDepth
	}
	if explicit["discovery-timeout"] {
		cfg.DiscoveryTimeout = discoveryTimeout
	}
	if explicit["katana-bin"] {
		cfg.KatanaBin = flagCfg.KatanaBin
	}
	if explicit["urlfinder-bin"] {
		cfg.URLFinderBin = flagCfg.URLFinderBin
	}
	if explicit["no-discovery"] {
		cfg.NoDiscovery = noDiscovery
	}
	if explicit["proxy"] {
		cfg.Proxy = flagCfg.Proxy
	}
	if explicit["insecure-tls"] {
		cfg.InsecureTLS = insecure
	}
	if explicit["no-redirect"] {
		cfg.NoRedirect = noRedirect
	}
	if explicit["oast-domain"] {
		cfg.OASTDomain = flagCfg.OASTDomain
	}
	if explicit["oast-token"] {
		cfg.OASTToken = flagCfg.OASTToken
	}
	if explicit["output"] {
		cfg.Output = output
	} else if configPath == "" && cfg.Output == "" {
		cfg.Output = output
	}
	if explicit["html"] {
		cfg.HTML = htmlOut
	} else if configPath == "" && cfg.HTML == "" {
		cfg.HTML = htmlOut
	}
	if explicit["sarif"] {
		cfg.SARIF = sarif
	}
	if explicit["audit-log"] {
		cfg.AuditLog = audit
	}
	if cfg.Output == "" {
		cfg.Output = "dragon-report.json"
	}
	if cfg.ConfigFile == "" {
		cfg.ConfigFile = configPath
	}

	if len(cfg.Modes) == 0 {
		return fmt.Errorf("--mode is required (or use dragon interactive)")
	}
	if !cfg.Authorized {
		return errors.New("--authorized is required")
	}
	if len(cfg.AllowedDomains) == 0 {
		return errors.New("--allow-domain is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println("Dragon — authorized web input testing")
	fmt.Printf("Scope: %s | Modes: %s | Max requests: %d\n", strings.Join(cfg.AllowedDomains, ","), joinModes(cfg.Modes), cfg.MaxRequests)
	if cfg.OASTDomain != "" {
		fmt.Printf("Interactsh OAST: %s (automatic callback registration and polling)\n", cfg.OASTDomain)
	}
	if cfg.InsecureTLS {
		fmt.Fprintln(os.Stderr, "[WARN] TLS certificate verification is disabled")
	}
	if cfg.AllowPrivate {
		fmt.Fprintln(os.Stderr, "[WARN] Private and loopback targets are allowed")
	}
	report, err := dragon.RunScan(ctx, cfg)
	if err != nil {
		return err
	}
	if err = dragon.WriteJSON(cfg.Output, report); err != nil {
		return err
	}
	if cfg.HTML != "" {
		if err = dragon.WriteHTML(cfg.HTML, report); err != nil {
			return err
		}
	}
	if cfg.SARIF != "" {
		if err = dragon.WriteSARIF(cfg.SARIF, report); err != nil {
			return err
		}
	}
	fmt.Printf("\nScan complete: %d requests, %d findings, %d skipped\n", report.RequestsSent, len(report.Findings), report.Skipped)
	fmt.Printf("JSON: %s\n", cfg.Output)
	if cfg.HTML != "" {
		fmt.Printf("HTML: %s\n", cfg.HTML)
	}
	if cfg.SARIF != "" {
		fmt.Printf("SARIF: %s\n", cfg.SARIF)
	}
	for _, f := range report.Findings {
		fmt.Printf("[%s] %s — %s (%s)\n", strings.ToUpper(f.Severity), f.Mode, f.Title, f.TargetURL)
	}
	return nil
}

func interactive() error {
	r := bufio.NewReader(os.Stdin)
	ask := func(label string) (string, error) {
		fmt.Print(label)
		v, e := r.ReadString('\n')
		return strings.TrimSpace(v), e
	}
	target, e := ask("Target URL or domain: ")
	if e != nil {
		return e
	}
	allow, e := ask("Authorized domain allowlist (e.g. example.com): ")
	if e != nil {
		return e
	}
	mode, e := ask("Modes (xss,blind-xss,ssrf,blind-ssrf,cmdi): ")
	if e != nil {
		return e
	}
	args := []string{"--allow-domain", allow, "--mode", mode, "--authorized"}
	if strings.Contains(target, "://") || strings.Contains(target, "/") {
		args = append(args, "--target", target)
	} else {
		args = append(args, "--domain", target)
	}
	for _, m := range parseModes(mode) {
		if m == dragon.ModeXSS {
			continue
		}
		path, err := ask(fmt.Sprintf("Payload file for %s (must be user-supplied): ", m))
		if err != nil {
			return err
		}
		args = append(args, "--payload-"+string(m), path)
	}
	needsOAST := false
	for _, selected := range parseModes(mode) {
		if selected == dragon.ModeBlindXSS || selected == dragon.ModeBlindSSRF || selected == dragon.ModeCMDI || selected == dragon.ModeSSRF {
			needsOAST = true
		}
	}
	if needsOAST {
		serverDomain, err := ask("Interactsh domain (required for callbacks; leave blank for reflection-only SSRF): ")
		if err != nil {
			return err
		}
		if serverDomain != "" {
			args = append(args, "--oast-domain", serverDomain)
		}
	}
	confirmation, err := ask("Confirm you are authorized to test this target. Type YES to continue: ")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(confirmation), "YES") {
		return errors.New("authorization was not confirmed; scan cancelled")
	}
	return runScan(args)
}

func parseModes(v string) []dragon.Mode {
	var out []dragon.Mode
	for _, p := range splitCSV(v) {
		if p == "all" {
			return dragon.AllModes
		}
		out = append(out, dragon.Mode(p))
	}
	return out
}
func splitCSV(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
func joinModes(v []dragon.Mode) string {
	p := make([]string, 0, len(v))
	for _, m := range v {
		p = append(p, string(m))
	}
	return strings.Join(p, ",")
}
func parseHeaders(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ";") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
