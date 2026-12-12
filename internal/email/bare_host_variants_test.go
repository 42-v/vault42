package email

import "testing"

// R6 V2-7. The bare-host autolink check took a top-level label of ASCII
// letters only, so a punycode or non-ASCII TLD, an IPv4 literal and a
// trailing-dot name carried a live code past it.
func TestGuardRefusesBareHostVariantsCarryingASecret(t *testing.T) {
	for _, html := range []string{
		`see evil.xn--p1ai/{{.Code}} now`,
		`see пример.рф/{{.Code}} now`,
		`see evil.рф/{{.Code}} now`,
		`see 203.0.113.7/{{.Code}} now`,
		`see 203.0.113.7:8080/{{.Code}} now`,
		`see 203.0.113.7?c={{.Code}}`,
		`see evil.example./{{.Code}} now`,
		`see EVIL.XN--P1AI/{{.Token}} now`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Your code", HTMLContent: html}); err == nil {
			t.Errorf("CompileOverride ACCEPTED a bare-host autolink carrying a secret: %s", html)
		}
	}
	for _, html := range []string{
		`<p>Your code is {{.Code}}. It expires soon.</p>`,
		`<p>Version 2.5.1 is here. Code {{.Code}}</p>`,
		`<p>Call 10.0.0.1 if it fails. Code {{.Code}}</p>`,
		`<p>Добро пожаловать. Ваш код {{.Code}}</p>`,
		`<p>Visit пример.рф for help. Code: {{.Code}}</p>`,
		`<p>Questions? Write to support@acme.example. Code: {{.Code}}</p>`,
	} {
		if _, err := CompileOverride(TemplateOverride{Subject: "Your code", HTMLContent: html}); err != nil {
			t.Errorf("CompileOverride refused ordinary prose %q: %v", html, err)
		}
	}
}

// The shapes the host test turns away: an empty label, a punycode label with a
// byte punycode does not use, a top-level label with a digit in its ASCII part,
// and a dotted quad with a label that is not a number.
func TestBareHostShapes(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"evil.example", true},
		{".evil.example", false},
		{"a..example", false},
	} {
		if got := bareHostAt(tc.text, 0); got != tc.want {
			t.Errorf("bareHostAt(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
	for _, tc := range []struct {
		label string
		want  bool
	}{
		{"xn--p1ai", true},
		{"xn--p1_ai", false},
		{"ab1", false},
		{"рф1", true},
	} {
		if got := isTopLevelLabel(tc.label); got != tc.want {
			t.Errorf("isTopLevelLabel(%q) = %v, want %v", tc.label, got, tc.want)
		}
	}
	if !isDottedQuad([]string{"203", "0", "113", "7"}) || isDottedQuad([]string{"203", "0", "113", "7a"}) {
		t.Error("isDottedQuad must take four numeric labels and only those")
	}
}
