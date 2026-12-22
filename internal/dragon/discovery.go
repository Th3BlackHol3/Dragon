package dragon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		b.max = 32 * 1024 * 1024
	}
	if len(p) > b.max-b.buf.Len() {
		return 0, fmt.Errorf("discovery output exceeded %d-byte safety limit", b.max)
	}
	return b.buf.Write(p)
}

func NormalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid target URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("only http and https targets are supported")
	}
	if u.User != nil {
		return "", fmt.Errorf("credentials in target URLs are not allowed")
	}
	u.Fragment = ""
	return u.String(), nil
}

func LoadTargets(cfg Config, scope Scope) ([]string, []string, []string, error) {
	var seeds []string
	if cfg.Target != "" {
		seeds = append(seeds, cfg.Target)
	}
	if cfg.Domain != "" {
		seeds = append(seeds, cfg.Domain)
	}
	if cfg.TargetsFile != "" {
		info, err := os.Stat(cfg.TargetsFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("stat targets file: %w", err)
		}
		if info.Size() > 10*1024*1024 {
			return nil, nil, nil, fmt.Errorf("targets file exceeds 10 MiB safety limit")
		}
		b, err := os.ReadFile(cfg.TargetsFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("open targets file: %w", err)
		}
		s := bufio.NewScanner(strings.NewReader(string(b)))
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				seeds = append(seeds, line)
			}
		}
		if err := s.Err(); err != nil {
			return nil, nil, nil, fmt.Errorf("read targets file: %w", err)
		}
	}
	if len(seeds) == 0 {
		return nil, nil, nil, fmt.Errorf("provide --target, --urls, or --domain")
	}
	var normalized []string
	for _, raw := range seeds {
		u, err := NormalizeTarget(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		if !scope.AllowsURL(u) {
			return nil, nil, nil, fmt.Errorf("target %s is outside the supplied allowlist", u)
		}
		normalized = append(normalized, u)
	}
	normalized = uniqueStrings(normalized)
	all := append([]string(nil), normalized...)
	var warnings []string
	if cfg.Domain != "" && !cfg.NoDiscovery {
		scopePattern := scopeRegex(scope)
		rateArg := fmt.Sprint(int(cfg.RatePerSecond))
		if rateArg == "0" {
			rateArg = "1"
		}
		tools := []struct {
			name, bin string
			args      []string
		}{
			{name: "katana", bin: cfg.KatanaBin, args: []string{"-u", normalizedDomainSeed(cfg.Domain), "-silent", "-jsonl", "-d", fmt.Sprint(cfg.MaxDepth), "-c", fmt.Sprint(cfg.Concurrency), "-rl", rateArg, "-cs", scopePattern}},
			{name: "urlfinder", bin: cfg.URLFinderBin, args: []string{"-d", domainOnly(cfg.Domain), "-silent", "-j", "-rl", rateArg, "-us", scopePattern}},
		}
		for _, tool := range tools {
			if tool.bin == "" {
				tool.bin = tool.name
			}
			ctx, cancel := context.WithTimeout(context.Background(), cfg.DiscoveryTimeout)
			cmd := exec.CommandContext(ctx, tool.bin, tool.args...)
			var stdout cappedBuffer
			stdout.max = 32 * 1024 * 1024
			cmd.Stdout, cmd.Stderr = &stdout, io.Discard
			err := cmd.Run()
			cancel()
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s discovery unavailable or failed (%v); continuing with supplied seed URL", tool.name, err))
				continue
			}
			for _, rawURL := range parseDiscovered(stdout.buf.Bytes()) {
				u, e := NormalizeTarget(rawURL)
				if e == nil && scope.AllowsURL(u) {
					all = append(all, u)
				}
			}
		}
	}
	return uniqueStrings(all), normalized, warnings, nil
}

func normalizedDomainSeed(v string) string {
	u, err := NormalizeTarget(v)
	if err != nil {
		return "https://" + strings.TrimPrefix(v, "https://")
	}
	return u
}
func domainOnly(v string) string {
	u, err := url.Parse(normalizedDomainSeed(v))
	if err != nil {
		return v
	}
	return u.Hostname()
}

func parseDiscovered(data []byte) []string {
	var out []string
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 4096), 2*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			out = append(out, line)
			continue
		}
		var v any
		if json.Unmarshal([]byte(line), &v) == nil {
			collectURLs(v, &out)
		}
	}
	return out
}

func collectURLs(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			if str, ok := val.(string); ok && (lk == "url" || lk == "endpoint" || lk == "input") && (strings.HasPrefix(str, "http://") || strings.HasPrefix(str, "https://")) {
				*out = append(*out, str)
			}
			collectURLs(val, out)
		}
	case []any:
		for _, val := range x {
			collectURLs(val, out)
		}
	}
}

func scopeRegex(scope Scope) string {
	parts := make([]string, 0, len(scope.domains))
	for _, d := range scope.domains {
		parts = append(parts, regexp.QuoteMeta(d))
	}
	return `(?i)^https?://([a-z0-9-]+\.)*(` + strings.Join(parts, `|`) + `)(:[0-9]+)?(/|$)`
}
