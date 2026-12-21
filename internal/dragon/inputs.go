package dragon

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

type Form struct {
	Action string
	Method string
	Fields []FormField
}
type FormField struct {
	Name  string
	Value string
}

var (
	formRE     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
	inputRE    = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
	textareaRE = regexp.MustCompile(`(?is)<textarea\b([^>]*)>(.*?)</textarea\s*>`)
	selectRE   = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select\s*>`)
	attrRE     = regexp.MustCompile(`(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	optionRE   = regexp.MustCompile(`(?is)<option\b([^>]*)>(.*?)</option\s*>`)
)

func hasAttr(raw, name string) bool {
	re := regexp.MustCompile(`(?i)(?:^|\s)` + regexp.QuoteMeta(name) + `(?:\s|=|$)`)
	return re.MatchString(raw)
}

func attrMap(raw string) map[string]string {
	m := map[string]string{}
	for _, x := range attrRE.FindAllStringSubmatch(raw, -1) {
		v := x[2]
		if v == "" {
			v = x[3]
		}
		if v == "" {
			v = x[4]
		}
		m[strings.ToLower(x[1])] = html.UnescapeString(v)
	}
	return m
}

// ExtractForms parses common, well-formed HTML form controls. It intentionally skips
// file/password/submit controls and does not execute JavaScript.
func ExtractForms(page, base string) []Form {
	var forms []Form
	for _, fm := range formRE.FindAllStringSubmatch(page, -1) {
		attrs := attrMap(fm[1])
		action, err := url.Parse(attrs["action"])
		if err != nil {
			continue
		}
		baseURL, err := url.Parse(base)
		if err != nil {
			continue
		}
		resolved := baseURL.ResolveReference(action)
		method := strings.ToUpper(attrs["method"])
		if method == "" {
			method = "GET"
		}
		if method != "GET" && method != "POST" {
			continue
		}
		form := Form{Action: resolved.String(), Method: method}
		for _, tg := range inputRE.FindAllStringSubmatch(fm[2], -1) {
			a := attrMap(tg[1])
			name := a["name"]
			t := strings.ToLower(a["type"])
			if t == "" {
				t = "text"
			}
			if name == "" || hasAttr(tg[1], "disabled") || t == "password" || t == "file" || t == "submit" || t == "button" || t == "reset" || t == "image" || t == "checkbox" || t == "radio" {
				continue
			}
			form.Fields = append(form.Fields, FormField{Name: name, Value: a["value"]})
		}
		for _, tg := range textareaRE.FindAllStringSubmatch(fm[2], -1) {
			a := attrMap(tg[1])
			if a["name"] != "" && !hasAttr(tg[1], "disabled") {
				form.Fields = append(form.Fields, FormField{Name: a["name"], Value: html.UnescapeString(tg[2])})
			}
		}
		for _, tg := range selectRE.FindAllStringSubmatch(fm[2], -1) {
			a := attrMap(tg[1])
			if a["name"] == "" || hasAttr(tg[1], "disabled") {
				continue
			}
			val := ""
			ops := optionRE.FindAllStringSubmatch(tg[2], -1)
			if len(ops) > 0 {
				oa := attrMap(ops[0][1])
				val = oa["value"]
				if val == "" {
					val = strings.TrimSpace(html.UnescapeString(ops[0][2]))
				}
			}
			form.Fields = append(form.Fields, FormField{Name: a["name"], Value: val})
		}
		if len(form.Fields) > 0 {
			forms = append(forms, form)
		}
	}
	return forms
}
