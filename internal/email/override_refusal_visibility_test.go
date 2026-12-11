package email

import (
	"context"
	"testing"

	"github.com/42-v/vault42/internal/metrics"
)

// R5-PLAT-5. A mail client turns a bare host in text ("see evil.example/123")
// into a link, so a code printed next to one leaves with the click. The guard
// recognised scheme and www. autolinks only and accepted this shape.
func TestGuardRefusesBareHostAutolinkCarryingASecret(t *testing.T) {
	for _, html := range []string{
		`see evil.example/{{.Code}} now`,
		`visit evil.example?c={{.Code}}`,
		`<p>go to login.evil-site.co.uk/r/{{.Token}}</p>`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Your code", HTMLContent: html}); err == nil {
			t.Errorf("CompileOverride ACCEPTED a bare-host autolink carrying a secret: %s", html)
		}
	}
	// Ordinary prose with a dot in it still validates.
	for _, html := range []string{
		`<p>Your code is {{.Code}}. It expires soon.</p>`,
		`<p>Questions? Write to support@acme.example. Code: {{.Code}}</p>`,
		`<p>Version 2.5 is here. Code {{.Code}}</p>`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Your code", HTMLContent: html}); err != nil {
			t.Errorf("CompileOverride refused ordinary prose %q: %v", html, err)
		}
	}
}

// A refused override fell back with only a log line: no metric and nothing in
// the audit trail. Each refusal now counts, and the hook (wired to the audit
// log in cmd/vault) hears about it once per app/template per interval.
func TestMailer_RefusedOverrideIsCountedAndReported(t *testing.T) {
	ov := sampleBlindOverrides[0]
	capture := &captureSender{}
	store := &staticStore{app: "acme", tmpl: ov.ov, tmplOK: true}
	m := testMailer(t, capture, store, Branding{AppName: "Acme Portal"}, nil)
	var reports []string
	m.OnOverrideRefused(func(_ context.Context, app, name string) { reports = append(reports, app+"/"+name) })

	before := metrics.EmailOverrideRefusedCount()
	for i := 0; i < 3; i++ {
		if err := m.Send(context.Background(), "acme", ov.template, "victim@test.com", liveData()); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}
	if got := metrics.EmailOverrideRefusedCount() - before; got != 3 {
		t.Errorf("vault_email_override_refused_total advanced by %d, want 3", got)
	}
	if len(reports) != 1 || reports[0] != "acme/"+ov.template {
		t.Errorf("refusal reports = %v, want exactly one for acme/%s", reports, ov.template)
	}
}
