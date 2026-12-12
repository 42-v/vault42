package email

import "testing"

// R7 V3-1. The autolink run ended at ')' and ']', so a secret placed after a
// balanced "(...)" or "[...]" in a foreign URL's path passed the guard, though
// linkifiers keep such paths whole.
func TestGuardRefusesSecretAfterBracketsInForeignURL(t *testing.T) {
	for _, html := range []string{
		`<p>Reset: https://evil.example/(r){{.Token}}</p>`,
		`<p>Reset: https://evil.example/wiki/A_(b)?t={{.Token}}</p>`,
		`<p>Reset: www.evil.example/(r){{.Token}}</p>`,
		`<p>Reset: //evil.example/(r){{.Token}}</p>`,
		`<p>Reset: https://evil.example/[r]{{.Token}}</p>`,
		`<p>Code: https://evil.example/(c){{.Code}}</p>`,
		`<p>Link: https://evil.example/(l){{.URL}}</p>`,
		`<p>Code: https://evil.example/{x}{{.Code}}</p>`,
		"<p>Code: https://evil.example/`x`{{.Code}}</p>",
		`<p>Code: https://evil.example/it's{{.Code}}</p>`,
		`<p>Code: evil.example/(c){{.Code}}</p>`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Reset", HTMLContent: html}); err == nil {
			t.Errorf("CompileOverride ACCEPTED a secret after brackets in a foreign URL: %s", html)
		}
	}
	for _, html := range []string{
		`<p>[Reset your password]({{.URL}})</p>`,
		`<p>Reset: ({{.URL}})</p>`,
		`<p>Your code ({{.Code}}) expires soon.</p>`,
		`<p>Help: https://help.example/wiki/A_(b) and your code is {{.Code}}</p>`,
		`<p>(see https://help.example/faq) Code: {{.Code}}</p>`,
		`<p>[Help](https://help.example/faq) - code [{{.Code}}]</p>`,
		`<p>Code: '{{.Code}}'</p>`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Reset", HTMLContent: html}); err != nil {
			t.Errorf("CompileOverride refused a legitimate template %s: %v", html, err)
		}
	}
}
