package dragon

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

type Scope struct{ domains []string }

func NewScope(items []string) (Scope, error) {
	if len(items) == 0 {
		return Scope{}, fmt.Errorf("at least one --allow-domain is required")
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, item := range strings.Split(raw, ",") {
			v := strings.ToLower(strings.TrimSpace(item))
			v = strings.TrimPrefix(v, "*.")
			v = strings.TrimSuffix(v, ".")
			if v == "" {
				continue
			}
			if strings.ContainsAny(v, "/:@?#") {
				return Scope{}, fmt.Errorf("invalid allowed domain %q", item)
			}
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return Scope{}, fmt.Errorf("at least one valid --allow-domain is required")
	}
	return Scope{domains: uniqueStrings(out)}, nil
}

func (s Scope) Domains() []string { return append([]string(nil), s.domains...) }

func (s Scope) AllowsURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, allowed := range s.domains {
		if host == allowed {
			return true
		}
		if net.ParseIP(host) == nil && strings.HasSuffix(host, "."+allowed) {
			return true
		}
	}
	return false
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
