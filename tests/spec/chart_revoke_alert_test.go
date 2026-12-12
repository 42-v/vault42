package spec_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vault_refresh_family_revoke_failures_total counts refresh-token families a
// refused rotation could not revoke: each is a family that stays live after the
// service decided it should die. A counter nobody alerts on is read by nobody,
// so the chart's PrometheusRule carries a rule for it, and this pins that the
// rule renders, names a series the binary actually exposes, and stays out of
// the output when the PrometheusRule is off.

const revokeAlertName = "VaultRefreshFamilyRevokeFailed"

func TestThePrometheusRuleAlertsOnAFamilyLeftLive(t *testing.T) {
	docs := renderWithMetrics(t, "--set", "metrics.prometheusRule.enabled=true")
	rule := docOfKind(t, docs, "PrometheusRule")

	var expr string
	found := false
	groups, _ := mapAt(rule, "spec")["groups"].([]any)
	for _, g := range groups {
		group, _ := g.(map[string]any)
		rules, _ := group["rules"].([]any)
		for _, r := range rules {
			entry, _ := r.(map[string]any)
			if entry["alert"] == revokeAlertName {
				found = true
				expr, _ = entry["expr"].(string)
				labels, _ := entry["labels"].(map[string]any)
				if labels["severity"] != "critical" {
					t.Errorf("%s severity = %v, want critical: a live family after a refused "+
						"rotation can be a stolen session that keeps rotating", revokeAlertName, labels["severity"])
				}
			}
		}
	}
	if !found {
		t.Fatalf("the rendered PrometheusRule has no %s alert", revokeAlertName)
	}
	const want = "increase(vault_refresh_family_revoke_failures_total[15m]) > 0"
	if strings.TrimSpace(expr) != want {
		t.Errorf("%s expr = %q, want %q", revokeAlertName, expr, want)
	}

	// The alert is only as good as the series name in it: a typo renders, loads
	// into Prometheus and never fires.
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "metrics", "metrics.go"))
	if err != nil {
		t.Fatalf("read metrics source: %v", err)
	}
	if !strings.Contains(string(src), `"vault_refresh_family_revoke_failures_total %d\n"`) {
		t.Error("internal/metrics does not expose vault_refresh_family_revoke_failures_total; the alert watches a series that does not exist")
	}
}

func TestThePrometheusRuleIsAbsentWhenAlertingIsOff(t *testing.T) {
	for _, doc := range renderWithMetrics(t) {
		if doc["kind"] == "PrometheusRule" {
			t.Fatal("a PrometheusRule rendered with metrics.prometheusRule.enabled=false")
		}
	}
}
