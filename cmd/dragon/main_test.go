package main

import (
	"strings"
	"testing"
)

func TestRenderBannerIncludesBrandAndVersion(t *testing.T) {
	got := renderBanner()
	for _, want := range []string{
		"▄▄▄▄  ▄▄▄▄",
		"Dragon v1.1.0 | Developed by Th3BlackHol3",
		"https://github.com/Th3BlackHol3",
		"https://twitter.com/Th3BlackHol3_",
		"https://www.linkedin.com/in/th3blackhol3/",
		"https://www.facebook.com/Th3BlackHol3",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderBanner() missing %q", want)
		}
	}
	if strings.Contains(got, "{{VERSION}}") {
		t.Fatal("renderBanner() left an unresolved version placeholder")
	}
}
