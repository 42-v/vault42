package adminapi

import (
	"strings"
	"testing"
)

// V42C-3. POST /admin/sessions/revoke-all ends every end user's session and
// leaves admin sessions alone (RevokeAllSessions). The dashboard sits it on the
// Admin Sessions page, and its button and prompt used to say they revoked admin
// sessions, so an operator answering a stolen admin session signed out every
// customer and left the stolen session alive. The words have to say what the
// route does.
func TestDashboardRevokeAllSaysItSignsOutEveryUser(t *testing.T) {
	js, err := staticFS.ReadFile("static/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	page, err := templateFS.ReadFile("templates/sessions.html")
	if err != nil {
		t.Fatal(err)
	}

	var button, prompt string
	for _, line := range strings.Split(string(page), "\n") {
		if strings.Contains(line, `data-action="revoke-all-sessions"`) {
			button = line
		}
	}
	src := string(js)
	if i := strings.Index(src, "case 'revoke-all-sessions':"); i >= 0 {
		rest := src[i:]
		if j := strings.Index(rest, "confirmModal("); j >= 0 {
			prompt = rest[j : j+strings.Index(rest[j:], ")")]
		}
	}
	if button == "" || prompt == "" {
		t.Fatalf("cannot find the revoke-all button (%q) or its prompt (%q)", button, prompt)
	}

	for what, text := range map[string]string{"button": button, "prompt": prompt} {
		lower := strings.ToLower(text)
		if strings.Contains(lower, "revoke all admin sessions") || strings.Contains(lower, "revoke all admin") {
			t.Errorf("the %s still says it revokes admin sessions: %s", what, text)
		}
		if !strings.Contains(lower, "user") {
			t.Errorf("the %s does not say it signs out users: %s", what, text)
		}
	}
	if !strings.Contains(strings.ToLower(prompt), "admin sessions are not revoked") {
		t.Errorf("the prompt does not say admin sessions survive: %s", prompt)
	}
}
