package dragon

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func WriteJSON(path string, report ScanReport) error {
	if path == "" {
		return nil
	}
	return writeFileAtomic(path, func(f *os.File) error { enc := json.NewEncoder(f); enc.SetIndent("", "  "); return enc.Encode(report) })
}

func WriteHTML(path string, report ScanReport) error {
	if path == "" {
		return nil
	}
	const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Dragon Scan Report</title><style>body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#202124}h1{border-bottom:3px solid #8b2332;padding-bottom:.5rem}.meta,.finding{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}.finding h3{margin-top:0}.pill{display:inline-block;background:#eee;border-radius:1rem;padding:.1rem .6rem;margin-right:.4rem}.sev-high{color:#a40020}.sev-medium{color:#8b4d00}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f5;padding:.8rem;border-radius:6px}small{color:#555}</style></head><body><h1>Dragon Web Security Test Report</h1><div class="meta"><b>Tool:</b> Dragon {{.ToolVersion}}<br><b>Started:</b> {{.StartedAt}}<br><b>Finished:</b> {{.FinishedAt}}<br><b>Requests:</b> {{.RequestsSent}} &nbsp; <b>Findings:</b> {{len .Findings}} &nbsp; <b>Skipped:</b> {{.Skipped}}<br><b>Modes:</b> {{range .Modes}}{{.}} {{end}}<br><b>Authorized scope:</b> {{range .Scope}}{{.}} {{end}}</div>{{if .Errors}}<h2>Warnings / Errors</h2><ul>{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}<h2>Findings</h2>{{if not .Findings}}<p>No findings were recorded. This does not prove the target is secure.</p>{{end}}{{range .Findings}}<section class="finding"><h3>{{.Title}}</h3><span class="pill">{{.Mode}}</span><span class="pill sev-{{.Severity}}">{{.Severity}}</span><span class="pill">Confidence: {{.Confidence}}</span><p><b>Target:</b> <code>{{.Method}} {{.TargetURL}}</code><br><b>Input:</b> {{.Surface}} {{.Parameter}}<br><b>HTTP status:</b> {{.StatusCode}}</p><p>{{.Evidence}}</p>{{if .Payload}}<b>Payload:</b><pre>{{.Payload}}</pre>{{end}}{{if .VerificationStatus}}<p><b>Verification:</b> {{.VerificationStatus}}{{if .XSSContext}} · <b>XSS context:</b> {{.XSSContext}}{{end}}</p>{{end}}{{if .Response}}<b>Response excerpt:</b><pre>{{.Response}}</pre>{{end}}{{if .OASTEvents}}<b>Out-of-band events:</b><ul>{{range .OASTEvents}}<li>{{.Time}} · {{.Protocol}} · {{.Method}} · {{.RemoteIP}}{{if .RequestExcerpt}}<pre>{{.RequestExcerpt}}</pre>{{end}}</li>{{end}}</ul>{{end}}<small>Finding ID: {{.ID}} · Observed: {{.ObservedAt}}</small></section>{{end}}<footer><small>Authorized testing only. Reflection is not proof of exploitability; validate findings manually.</small></footer></body></html>`
	t, err := template.New("report").Parse(page)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, func(f *os.File) error { return t.Execute(f, report) })
}

func WriteSARIF(path string, report ScanReport) error {
	if path == "" {
		return nil
	}
	type location struct {
		PhysicalLocation map[string]any `json:"physicalLocation"`
	}
	type result struct {
		RuleID     string            `json:"ruleId"`
		Level      string            `json:"level"`
		Message    map[string]string `json:"message"`
		Locations  []location        `json:"locations,omitempty"`
		Properties map[string]any    `json:"properties,omitempty"`
	}
	rules := map[string]bool{}
	var results []result
	for _, f := range report.Findings {
		rid := "DRAGON-" + strings.ToUpper(strings.ReplaceAll(string(f.Mode), "-", "_"))
		rules[rid] = true
		level := "note"
		if f.Severity == "high" {
			level = "error"
		} else if f.Severity == "medium" {
			level = "warning"
		}
		results = append(results, result{RuleID: rid, Level: level, Message: map[string]string{"text": f.Title + ": " + f.Evidence}, Locations: []location{{PhysicalLocation: map[string]any{"artifactLocation": map[string]any{"uri": f.TargetURL}}}}, Properties: map[string]any{"findingId": f.ID, "confidence": f.Confidence, "surface": f.Surface, "parameter": f.Parameter, "verificationStatus": f.VerificationStatus, "xssContext": f.XSSContext}})
	}
	var rulesOut []map[string]any
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rulesOut = append(rulesOut, map[string]any{"id": id, "shortDescription": map[string]string{"text": strings.TrimPrefix(id, "DRAGON-")}})
	}
	data := map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "Dragon", "version": Version, "rules": rulesOut}}, "results": results}}}
	return writeFileAtomic(path, func(f *os.File) error { enc := json.NewEncoder(f); enc.SetIndent("", "  "); return enc.Encode(data) })
}

func writeFileAtomic(path string, write func(*os.File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil && filepath.Dir(path) != "." {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".dragon-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err = write(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	ok = true
	return nil
}
