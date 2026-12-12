// What a chart renders is what a cluster runs, and each of these rendered correctly
// by every check the chart had, while doing something other than what its values said.
package spec_test

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// renderOverlay renders the chart with a values overlay under a release name other
// than the one the overlays happen to be written against.
func renderOverlay(t *testing.T, release string, args ...string) []map[string]any {
	t.Helper()
	helm := requireTool(t, "helm", "the rendered manifests cannot be produced, and the bridge and overlay wiring goes unasserted")
	// The package's render baseline first (see chartRenderBaseline), so a test's
	// own --set still wins.
	all := append([]string{"template", release, chartDir, "--namespace", "vault"}, chartRenderBaseline...)
	all = append(all, args...)
	cmd := exec.Command(helm, all...) // #nosec G204 -- fixed args over paths inside this repo
	cmd.Dir = repoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm template %v failed: %v\n%s", args, err, stderr.String())
	}
	var docs []map[string]any
	dec := yaml.NewDecoder(&stdout)
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return docs
			}
			t.Fatalf("decode rendered manifests: %v", err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
}

func findDoc(t *testing.T, docs []map[string]any, kind, nameSuffix string) map[string]any {
	t.Helper()
	for _, d := range docs {
		meta, _ := d["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if d["kind"] == kind && strings.HasSuffix(name, nameSuffix) {
			return d
		}
	}
	t.Fatalf("no %s named *%s in the render", kind, nameSuffix)
	return nil
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch key := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[key]
		case int:
			s, ok := v.([]any)
			if !ok || key >= len(s) {
				return nil
			}
			v = s[key]
		}
	}
	return v
}

// The bridge exists to sit in front of the vault. cloudflared switched to it in
// bridge mode and the ingress did not, so an install with an ingress enabled sent
// every request straight to the real vault, past all of it, while looking deployed.
func TestAnIngressInBridgeModeRoutesToTheBridge(t *testing.T) {
	docs := renderOverlay(t, "r1", "-f", "charts/vault/values-bridge.yaml",
		"--set", "adminGateway.tls.secretName=admin-tls",
		"--set", "ingress.enabled=true",
		"--set", "ingress.hosts[0].host=vault.example.com",
		"--set", "ingress.hosts[0].paths[0].path=/",
		"--set", "ingress.hosts[0].paths[0].pathType=Prefix")
	ing := findDoc(t, docs, "Ingress", "")
	got := dig(ing, "spec", "rules", 0, "http", "paths", 0, "backend", "service", "name")
	s, _ := got.(string)
	if !strings.HasSuffix(s, "-bridge") {
		t.Errorf("ingress backend = %v, want the bridge Service: this path skips the bridge entirely", got)
	}

	plain := renderOverlay(t, "r1",
		"--set", "adminGateway.tls.secretName=admin-tls",
		"--set", "ingress.enabled=true",
		"--set", "ingress.hosts[0].host=vault.example.com",
		"--set", "ingress.hosts[0].paths[0].path=/",
		"--set", "ingress.hosts[0].paths[0].pathType=Prefix")
	got = dig(findDoc(t, plain, "Ingress", ""), "spec", "rules", 0, "http", "paths", 0, "backend", "service", "name")
	if s, _ := got.(string); strings.HasSuffix(s, "-bridge") {
		t.Errorf("ingress backend = %v with no bridge enabled, which is a Service that does not exist", got)
	}
}

// vaultAppPortRule returns the vault NetworkPolicy's ingress rule for 8080.
func vaultAppPortRule(t *testing.T, docs []map[string]any) map[string]any {
	t.Helper()
	for _, d := range docs {
		if d["kind"] != "NetworkPolicy" || dig(d, "spec", "podSelector", "matchLabels", "app.kubernetes.io/component") != "vault" {
			continue
		}
		rules, _ := dig(d, "spec", "ingress").([]any)
		for _, r := range rules {
			rule, _ := r.(map[string]any)
			if dig(rule, "ports", 0, "port") == 8080 {
				return rule
			}
		}
	}
	t.Fatal("no vault NetworkPolicy rule for port 8080 in the render")
	return nil
}

// values-bridge trusts all of RFC1918 as proxies, because a pod address is not
// predictable. With port 8080 open to anything, that let any pod in the cluster talk
// to the vault directly, set X-Forwarded-For to whatever it liked, and be believed:
// its own rate-limit bucket, audit attribution and fingerprint, past the bridge.
func TestInBridgeModeOnlyTheBridgeReachesTheVaultPort(t *testing.T) {
	docs := renderOverlay(t, "r1", "-f", "charts/vault/values-bridge.yaml",
		"--set", "adminGateway.tls.secretName=admin-tls")
	rule := vaultAppPortRule(t, docs)
	if got := dig(rule, "from", 0, "podSelector", "matchLabels", "app.kubernetes.io/component"); got != "bridge" {
		t.Errorf("port 8080 admits %v in bridge mode, want only the bridge's pods", rule["from"])
	}
}

// Nothing else fronts the vault outside bridge mode, so 8080 has to stay reachable.
func TestWithoutABridgeTheVaultPortStaysOpenToTheIngress(t *testing.T) {
	docs := renderOverlay(t, "r1", "--set", "adminGateway.tls.secretName=admin-tls", "--set", "networkPolicy.enabled=true")
	if from := vaultAppPortRule(t, docs)["from"]; from != nil {
		t.Errorf("port 8080 is restricted to %v with no bridge, which cuts off the ingress", from)
	}
}

func envOf(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	out := map[string]any{}
	containers, _ := dig(doc, "spec", "template", "spec", "containers").([]any)
	for _, c := range containers {
		env, _ := dig(c, "env").([]any)
		for _, e := range env {
			name, _ := dig(e, "name").(string)
			out[name] = dig(e, "value")
		}
	}
	return out
}

// Each of these reached the vault and not the gateway, which is where it does its work.
func TestTheGatewayGetsTheSettingsItConsumes(t *testing.T) {
	docs := renderOverlay(t, "r1",
		"--set", "adminGateway.tls.secretName=admin-tls",
		"--set", "adminGateway.enabled=true",
		"--set", "adminGateway.hostNetwork=true",
		"--set", "keyRotation.enabled=true",
		"--set", "secrets.keys.recoveryPublicKey=recovery-pub",
		"--set", "email.maxTemplateSize=4096")
	env := envOf(t, findDoc(t, docs, "Deployment", "-admin-gateway"))

	// Without it an admin erasure writes no escrow, while a self-service one does.
	if v, _ := env["VAULT_RECOVERY_PUBLIC_KEY_FILE"].(string); !strings.HasSuffix(v, "recovery-pub") {
		t.Errorf("VAULT_RECOVERY_PUBLIC_KEY_FILE = %v", env["VAULT_RECOVERY_PUBLIC_KEY_FILE"])
	}
	// The gateway is the only reader; the vault was being given it for nothing.
	if env["VAULT_MAX_EMAIL_TEMPLATE_SIZE"] != "4096" {
		t.Errorf("VAULT_MAX_EMAIL_TEMPLATE_SIZE = %v", env["VAULT_MAX_EMAIL_TEMPLATE_SIZE"])
	}
	if env["VAULT_KEY_ROTATION_DB"] != "true" {
		t.Errorf("VAULT_KEY_ROTATION_DB = %v: without it the key routes answer 503 in database mode", env["VAULT_KEY_ROTATION_DB"])
	}

	off := envOf(t, findDoc(t, renderOverlay(t, "r1",
		"--set", "adminGateway.tls.secretName=admin-tls",
		"--set", "adminGateway.enabled=true",
		"--set", "adminGateway.hostNetwork=true"), "Deployment", "-admin-gateway"))
	if _, set := off["VAULT_KEY_ROTATION_DB"]; set {
		t.Error("VAULT_KEY_ROTATION_DB is set with rotation off, so the key routes act on a key nobody signs with")
	}
}

func egressPorts(t *testing.T, doc map[string]any) map[any]bool {
	t.Helper()
	ports := map[any]bool{}
	rules, _ := dig(doc, "spec", "egress").([]any)
	for _, r := range rules {
		list, _ := dig(r, "ports").([]any)
		for _, p := range list {
			ports[dig(p, "port")] = true
		}
	}
	return ports
}

// The honeypot has an alert webhook, and its NetworkPolicy dropped the connection to
// it: the first attacker to touch a trap raised no alarm anywhere.
func TestAHoneypotWithAWebhookCanReachIt(t *testing.T) {
	base := []string{
		"-f", "charts/vault/values-bridge.yaml",
		"--set", "adminGateway.tls.secretName=admin-tls",
	}
	withHook := renderOverlay(t, "r1", append(base, "--set", "honeypotInstance.webhookURL=https://alerts.example.com/h")...)
	if !egressPorts(t, findDoc(t, withHook, "NetworkPolicy", "-honeypot"))[443] {
		t.Error("the honeypot's egress has no 443, so its webhook can never fire")
	}
	without := renderOverlay(t, "r1", append(base, "--set", "honeypotInstance.webhookURL=")...)
	if egressPorts(t, findDoc(t, without, "NetworkPolicy", "-honeypot"))[443] {
		t.Error("the honeypot has 443 open with no webhook to send to")
	}
}

// Two values files hard-code names that only exist under one release name. The chart's
// documented install is `helm install vault42 -f values-embedded.yaml`, whose Service is
// vault42-vault-auth-postgres, so DB_HOST: vault-postgres pointed at nothing. Same for
// Redis, and the NetworkPolicy selector named a label the Postgres pod does not carry,
// so it selected nothing at all.
func TestAnOverlayNamesTheServicesItDeploys(t *testing.T) {
	for _, tc := range []struct {
		name, values string
		wantRedis    bool
	}{
		{"embedded", "charts/vault/values-embedded.yaml", false},
		{"honeypot", "charts/vault/values-honeypot.yaml", false},
		{"bridge", "charts/vault/values-bridge.yaml", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const release = "someother"
			docs := renderOverlay(t, release, "-f", tc.values, "--set", "adminGateway.tls.secretName=admin-tls")

			services := map[string]bool{}
			for _, d := range docs {
				if d["kind"] == "Service" {
					name, _ := dig(d, "metadata", "name").(string)
					services[name] = true
				}
			}
			var cm map[string]any
			for _, d := range docs {
				if d["kind"] == "ConfigMap" && dig(d, "data", "DB_HOST") != nil && !strings.Contains(dig(d, "metadata", "name").(string), "honeypot") {
					cm = d
				}
			}
			if cm == nil {
				t.Fatal("no ConfigMap carrying DB_HOST")
			}
			if host, _ := dig(cm, "data", "DB_HOST").(string); !services[host] {
				t.Errorf("DB_HOST = %q, and this release has no such Service (it has %v)", host, keys(services))
			}
			if tc.wantRedis {
				addr, _ := dig(cm, "data", "REDIS_ADDR").(string)
				if !services[strings.TrimSuffix(addr, ":6379")] {
					t.Errorf("REDIS_ADDR = %q, and this release has no such Service", addr)
				}
				bridgeCM := findDoc(t, docs, "ConfigMap", "-bridge")
				addr, _ = dig(bridgeCM, "data", "BRIDGE_REDIS_ADDR").(string)
				if !services[strings.TrimSuffix(addr, ":6379")] {
					t.Errorf("BRIDGE_REDIS_ADDR = %q, and this release has no such Service", addr)
				}
			}

			// The selector has to match the pod the chart actually runs.
			var postgresLabels map[string]any
			for _, d := range docs {
				name, _ := dig(d, "metadata", "name").(string)
				if d["kind"] == "StatefulSet" && strings.HasSuffix(name, "-postgres") && !strings.Contains(name, "honeypot") {
					postgresLabels, _ = dig(d, "spec", "template", "metadata", "labels").(map[string]any)
				}
			}
			if postgresLabels == nil {
				t.Fatal("no Postgres StatefulSet in the render")
			}
			for _, d := range docs {
				if d["kind"] != "NetworkPolicy" || dig(d, "spec", "podSelector", "matchLabels", "app.kubernetes.io/component") != "vault" {
					continue
				}
				rules, _ := dig(d, "spec", "egress").([]any)
				for _, r := range rules {
					if dig(r, "ports", 0, "port") != 5432 {
						continue
					}
					sel, _ := dig(r, "to", 0, "podSelector", "matchLabels").(map[string]any)
					for k, v := range sel {
						if postgresLabels[k] != v {
							t.Errorf("the vault's 5432 egress selects %s=%v, and the Postgres pod has %v", k, v, postgresLabels)
						}
					}
				}
			}
		})
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
