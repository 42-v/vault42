package email

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/metrics"
)

// The file door, at send. validateTemplate is the one gate both kinds of
// operator-authored template pass, and a stored override is judged again for
// every message it renders (template_guard_send_test.go). A file override was
// judged once, when the process started, against sample data: the same
// sample-blind branch that hid from the write path of a stored override hid from
// the load of a file, and was then sent in every message.

// rendererOverFile writes one override file and loads a renderer over it.
func rendererOverFile(t *testing.T, name, subject, content string) (*TemplateRenderer, error) {
	t.Helper()
	dir := t.TempDir()
	src := `{{define "subject"}}` + subject + `{{end}}{{define "content"}}` + content + `{{end}}`
	if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(src), 0o600); err != nil { // #nosec G703 -- dir is t.TempDir()
		t.Fatalf("write override: %v", err)
	}
	return NewTemplateRenderer(dir)
}

// builtinRender is what the embedded template makes of the same message.
func builtinRender(t *testing.T, name string, data TemplateData) (subject, html, text string) {
	t.Helper()
	r, err := NewTemplateRenderer("")
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}
	return r.Render(name, data)
}

// The overrides the review planted as stored rows, as files. No message leaves
// carrying the live link, token or code toward a host the operator did not
// configure; the mail still goes out, on the embedded template, and the refusal
// is counted where an operator's monitoring will meet it.
func TestFileOverride_ThatHidesFromValidationIsNotSent(t *testing.T) {
	for _, tt := range sampleBlindOverrides {
		t.Run(tt.name, func(t *testing.T) {
			r, err := rendererOverFile(t, tt.template, tt.ov.Subject, tt.ov.HTMLContent)
			if err != nil {
				// Refusing it at load is an equally good answer.
				return
			}
			refused := metrics.EmailOverrideRefusedCount()

			subject, html, text := r.Render(tt.template, liveData())

			if strings.Contains(html, "evil.example") || strings.Contains(text, "evil.example") {
				t.Fatalf("the message carries the override's exfiltration target:\n%s", html)
			}
			wantSubject, wantHTML, _ := builtinRender(t, tt.template, liveData())
			if subject != wantSubject || html != wantHTML {
				t.Errorf("the message is not the embedded template's render: subject %q", subject)
			}
			if got := metrics.EmailOverrideRefusedCount() - refused; got != 1 {
				t.Errorf("refusals counted = %d, want 1", got)
			}
		})
	}
}

// A subject may not carry a secret at all, and that is asked of the message
// being sent, not only of the samples: this one shows the code only to the app
// that is really sending.
func TestFileOverride_SubjectRuleHoldsForTheMessageBeingSent(t *testing.T) {
	r, err := rendererOverFile(t, TemplateEmailOTP,
		`{{if eq .AppName "Acme Portal"}}{{.Code}} is your sign-in code{{else}}Your sign-in code{{end}}`,
		`<p>Your code is {{.Code}}</p>`)
	if err != nil {
		return
	}

	subject, html, _ := r.Render(TemplateEmailOTP, liveData())

	if strings.Contains(subject, liveCode) {
		t.Fatalf("the subject carries the live code: %q", subject)
	}
	if wantSubject, wantHTML, _ := builtinRender(t, TemplateEmailOTP, liveData()); subject != wantSubject || html != wantHTML {
		t.Errorf("the message is not the embedded template's render: subject %q", subject)
	}
}

// What the send-time check must not cost: an override that does what the guard
// has always allowed is the message that is sent, branding branch included, and
// nothing is counted as refused.
func TestFileOverride_LegitimateOverrideIsStillTheMessageSent(t *testing.T) {
	r, err := rendererOverFile(t, TemplatePasswordReset,
		`Reset your {{.AppName}} password`,
		`<h2>{{.Subject}}</h2>{{if .LogoURL}}<img src="{{.LogoURL}}" alt="{{.AppName}}">{{end}}`+
			`<p style="color:{{.PrimaryColor}}">Acme house style. Code: <strong>{{.Code}}</strong></p>`+
			`<p><a href="{{.URL}}">Reset your password</a> or paste {{.URL}}</p>`+
			`<p><a href="https://help.acme.test/reset">Help</a> from {{.IP}} on {{.Device}} in {{.Country}}</p>`)
	if err != nil {
		t.Fatalf("NewTemplateRenderer refused a legitimate override: %v", err)
	}
	refused := metrics.EmailOverrideRefusedCount()

	for _, logo := range []string{"", "https://cdn.acme.test/logo.png"} {
		d := liveData()
		d.LogoURL, d.PrimaryColor, d.IP, d.Device = logo, "#00FF42", "198.51.100.7", "Firefox on Linux"
		subject, html, _ := r.Render(TemplatePasswordReset, d)
		if subject != "Reset your Acme Portal password" {
			t.Errorf("subject (logo %q) = %q", logo, subject)
		}
		for _, want := range []string{"Acme house style", `href="` + liveResetURL + `"`, liveCode, "<h2>Reset your Acme Portal password</h2>"} {
			if !strings.Contains(html, want) {
				t.Errorf("the message (logo %q) is not the override's render, %q is missing:\n%s", logo, want, html)
			}
		}
	}
	if got := metrics.EmailOverrideRefusedCount() - refused; got != 0 {
		t.Errorf("refusals counted = %d for an override that was sent, want 0", got)
	}
}

// A file that passes validation and still cannot be laid into the layout is a
// start-up error naming the file's template, as it always was: validation parses
// the override alone, where a block named after the template is just a block.
func TestNewTemplateRenderer_OverrideThatValidatesAndCannotJoinTheLayout(t *testing.T) {
	dir := t.TempDir()
	src := `<p>stray</p>{{define "` + TemplateEmailOTP + `"}}<p>again</p>{{end}}`
	if err := os.WriteFile(filepath.Join(dir, TemplateEmailOTP+".html"), []byte(src), 0o600); err != nil { // #nosec G703 -- dir is t.TempDir()
		t.Fatalf("write override: %v", err)
	}
	if err := validateTemplate([]byte(src)); err != nil {
		t.Fatalf("the fixture has to pass validation to reach the parse it is about: %v", err)
	}

	_, err := NewTemplateRenderer(dir)

	if err == nil || !strings.Contains(err.Error(), "parse content for "+TemplateEmailOTP) {
		t.Fatalf("NewTemplateRenderer = %v, want the parse failure for %s", err, TemplateEmailOTP)
	}
}
