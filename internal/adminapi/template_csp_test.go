package adminapi

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The gateway sends style-src 'self', so a browser drops every style attribute
// in a page. The confirmation dialog was hidden by one: it stayed an invisible
// layer over the whole page and took every mouse click, on the login page too.
func TestTemplatesCarryNoInlineStyle(t *testing.T) {
	pages, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("templates: %v, %v", pages, err)
	}
	inline := regexp.MustCompile(`(?i)<style|\sstyle\s*=`)
	for _, page := range pages {
		body, err := templateFS.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			if inline.MatchString(line) {
				t.Errorf("%s:%d carries a style the CSP blocks: %s", page, i+1, strings.TrimSpace(line))
			}
		}
	}

	layout, err := os.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(layout), `class="modal-overlay start-hidden"`) {
		t.Error("the confirmation dialog does not start hidden")
	}
	css, err := staticFS.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	// It has to follow .modal-overlay's own display, which is as specific.
	hidden := strings.LastIndex(string(css), ".start-hidden {\n    display: none;\n}")
	if hidden < 0 || hidden < strings.LastIndex(string(css), "display: flex") {
		t.Error("style.css does not end with the .start-hidden rule")
	}
}
