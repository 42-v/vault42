package spec_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// chartRenderBaseline is the value every chart render in this package needs
// before it can reach the template under test. The production profile refuses
// to render with trustedProxies empty (vault42 would refuse to start), so the
// renders that gate other things name a proxy range. Not "none": that is
// refused with ingress, bridge or cloudflared enabled, which several shipped
// values files enable. A --set wins over every -f, so the baseline replaces a
// values file's own trustedProxies; a test that sets trustedProxies itself
// passes it after this baseline, and the later --set wins.
var chartRenderBaseline = []string{"--set", "trustedProxies=10.0.0.0/8"}

// The shipped values leave trustedProxies empty on purpose: the right value is
// the hop in front of the pod, which only the operator knows. Rendering the
// production profile without it must fail with a message that names the
// setting, rather than ship a Deployment that crash-loops on Config.Validate.
func TestTheProductionChartRefusesAnEmptyTrustedProxies(t *testing.T) {
	_, stderr, err := helmTemplate(t, "--set", "trustedProxies=")
	if err == nil {
		t.Fatal("helm rendered the production profile with trustedProxies empty; vault42 refuses to start on that release")
	}
	if !strings.Contains(stderr, "trustedProxies is empty") {
		t.Errorf("the render failure does not name trustedProxies:\n%s", stderr)
	}
}

func TestTheChartPassesTrustedProxiesThrough(t *testing.T) {
	stdout, stderr, err := helmTemplate(t, "--set", "trustedProxies=10.0.0.0/8")
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, `TRUSTED_PROXIES: "10.0.0.0/8"`) {
		t.Error("the rendered ConfigMap does not carry TRUSTED_PROXIES from trustedProxies")
	}
}

// R5-PLAT-4: the chart accepted trustedProxies=none while it rendered the very
// proxy in front of the pod (an Ingress, the bridge or the tunnel), which is
// the shared-bucket outage the setting exists to stop, now with the operator's
// acknowledgement on it. It also accepted ranges that trust every client's own
// X-Forwarded-For.
func TestTheProductionChartRefusesTrustedProxyValuesThatDefeatTheSetting(t *testing.T) {
	refused := [][]string{
		{"--set", "trustedProxies=none", "--set", "ingress.enabled=true"},
		{"--set", "trustedProxies=NONE", "--set", "bridge.enabled=true"},
		{"--set", "trustedProxies=none", "--set", "cloudflared.enabled=true"},
		{"--set", "trustedProxies=0.0.0.0/0"},
		{"--set", "trustedProxies=10.0.0.0/8\\,::/0"},
		{"--set", "trustedProxies=::ffff:0.0.0.0/96"},
	}
	for _, args := range refused {
		if _, _, err := helmTemplate(t, args...); err == nil {
			t.Errorf("helm rendered the production profile with %v", args)
		}
	}
	for _, args := range [][]string{
		{"--set", "trustedProxies=none"},
		{"--set", "trustedProxies=10.0.0.0/8", "--set", "ingress.enabled=true"},
		{"--set", "trustedProxies=2001:db8::/32"},
	} {
		if _, stderr, err := helmTemplate(t, args...); err != nil {
			t.Errorf("helm refused %v: %v\n%s", args, err, stderr)
		}
	}
}

// R5-PLAT-3: once the default render failed by design, CI, the release
// workflow and release-check still rendered the bare defaults, and the
// documented install commands passed no trustedProxies. Every command that
// renders or installs this chart without a values file must name the setting.
func TestEveryDefaultChartRenderNamesTrustedProxies(t *testing.T) {
	root := repoRoot(t)
	files := []string{
		".github/workflows/ci.yml", ".github/workflows/release.yml", "scripts/release-check.sh",
		"README.md", "charts/vault/README.md", "docs/deployment-guide.md", "docs/admin-gateway.md",
		"docs/bridge.md", "docs/UPGRADING.md",
	}
	render := regexp.MustCompile(`helm (template|install|upgrade --install|upgrade)\s+\S+\s+(charts/vault|oci://\S+)`)
	found := 0
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			if !render.MatchString(line) {
				continue
			}
			found++
			// The command, with its backslash continuations.
			cmd := line
			for j := i; strings.HasSuffix(strings.TrimSpace(lines[j]), "\\") && j+1 < len(lines); j++ {
				cmd += "\n" + lines[j+1]
			}
			if strings.Contains(cmd, "values-") || strings.Contains(cmd, `-f "$`) || strings.Contains(cmd, "trustedProxies") {
				continue
			}
			// A render that is expected to fail says so.
			if strings.Contains(cmd, "must fail") || strings.Contains(lines[max(i-1, 0)], "must fail") {
				continue
			}
			t.Errorf("%s:%d renders the chart's defaults with no trustedProxies, which fails by design:\n%s", f, i+1, cmd)
		}
	}
	if found < 8 {
		t.Fatalf("found only %d chart render commands; the gate is not reading the files", found)
	}
}
