package main

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R2-SUP-4. scripts/generate-admin-certs.sh issued the gateway's server
// certificate and the operator's client certificate from one CA, and neither
// leaf carried an extended key usage. RFC 5280 reads that as "good for every
// purpose", so crypto/tls's own clientAuth check passed the server certificate
// when it was presented back as a client certificate: whoever could read the
// vault-admin-tls Secret held a working admin-plane client credential whenever
// ADMIN_GW_CLIENT_CN_ALLOWLIST was unset, which is the chart default.
//
// noEKULeaf issues the shape the old script produced.
func (p *pki) noEKULeaf(t *testing.T, cn string, server bool) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial(0)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	if server {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	c := issueCert(t, p.ca, tmpl)
	return tls.Certificate{Certificate: [][]byte{c.der}, PrivateKey: c.key}
}

func TestClientCertificateMustCarryClientAuthEKU(t *testing.T) {
	// No allowlist and no CRL: the unpinned gateway, where the CA is the only
	// boundary and where the server certificate used to get in.
	t.Run("unpinned gateway refuses a leaf with no extended key usage", func(t *testing.T) {
		f := newFixture(t)
		c := f.start(t)

		f.mustBeRefused(t, f.pki.noEKULeaf(t, "admin-gateway", true),
			"the gateway's own server certificate, as the old script issued it, presented as a client certificate")
		f.mustBeRefused(t, f.pki.noEKULeaf(t, "admin-operator", false),
			"a client certificate with no extended key usage")
		f.mustReach(t, f.pki.clientCert, "the operator certificate carrying clientAuth")

		c.stopCleanly(t)
	})

	// An allowlist entry that happens to name the server certificate must not
	// be what decides this.
	t.Run("pinned gateway refuses it before the allowlist is consulted", func(t *testing.T) {
		f := newFixture(t)
		c := f.start(t, "ADMIN_GW_CLIENT_CN_ALLOWLIST=dns:localhost,cn:admin-operator")

		f.mustBeRefused(t, f.pki.noEKULeaf(t, "admin-gateway", true),
			"a server-shaped leaf whose DNS SAN is on the allowlist")
		f.mustReach(t, f.pki.clientCert, "the operator certificate carrying clientAuth")

		c.stopCleanly(t)
	})

	// The upgrade path for operator certificates cut by the old script.
	t.Run("the opt-out admits a leaf with no extended key usage and says so", func(t *testing.T) {
		f := newFixture(t)
		c := f.start(t, "ADMIN_GW_ALLOW_CLIENT_CERT_WITHOUT_EKU=true")

		f.mustReach(t, f.pki.noEKULeaf(t, "admin-operator", false), "a legacy operator certificate under the opt-out")
		if !strings.Contains(c.stderr.String(), "SECURITY WARNING: ADMIN_GW_ALLOW_CLIENT_CERT_WITHOUT_EKU") {
			t.Error("the opt-out was honoured without a startup warning")
		}

		c.stopCleanly(t)
	})
}

// A leaf that names some other usage is refused whatever the opt-out says; the
// opt-out is for certificates with no extension, not for server certificates.
func TestCheckKeyUsage(t *testing.T) {
	leaf := func(eku ...x509.ExtKeyUsage) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, ExtKeyUsage: eku}
	}
	for _, tt := range []struct {
		name       string
		leaf       *x509.Certificate
		allowNoEKU bool
		wantErr    bool
	}{
		{"clientAuth", leaf(x509.ExtKeyUsageClientAuth), false, false},
		{"clientAuth among others", leaf(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth), false, false},
		{"no EKU", leaf(), false, true},
		{"no EKU with the opt-out", leaf(), true, false},
		{"serverAuth only", leaf(x509.ExtKeyUsageServerAuth), false, true},
		{"serverAuth only with the opt-out", leaf(x509.ExtKeyUsageServerAuth), true, true},
		{"any", leaf(x509.ExtKeyUsageAny), false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := clientIdentityPolicy{allowNoEKU: tt.allowNoEKU}.checkKeyUsage(tt.leaf)
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkKeyUsage = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// The script itself: what it issues is what the gateway now requires.
func TestGenerateAdminCertsScriptSetsExtendedKeyUsage(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	script, err := filepath.Abs("../../scripts/generate-admin-certs.sh")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if b, err := exec.Command("bash", script, out).CombinedOutput(); err != nil {
		t.Fatalf("generate-admin-certs.sh: %v\n%s", err, b)
	}

	for file, want := range map[string]x509.ExtKeyUsage{
		"server.crt": x509.ExtKeyUsageServerAuth,
		"client.crt": x509.ExtKeyUsageClientAuth,
	} {
		pemBytes, err := os.ReadFile(filepath.Join(out, file))
		if err != nil {
			t.Fatal(err)
		}
		certs := allCertificates(pemBytes)
		if len(certs) != 1 {
			t.Fatalf("%s: %d certificates", file, len(certs))
		}
		if got := certs[0].ExtKeyUsage; len(got) != 1 || got[0] != want {
			t.Errorf("%s: extended key usage = %v, want exactly [%v]", file, got, want)
		}
	}

	// The server certificate is not a client certificate, the client one is.
	policy := clientIdentityPolicy{}
	server, _ := os.ReadFile(filepath.Join(out, "server.crt"))
	client, _ := os.ReadFile(filepath.Join(out, "client.crt"))
	if err := policy.checkKeyUsage(allCertificates(server)[0]); err == nil {
		t.Error("the generated server certificate passes the client key-usage check")
	}
	if err := policy.checkKeyUsage(allCertificates(client)[0]); err != nil {
		t.Errorf("the generated client certificate is refused: %v", err)
	}
}

// R2-ADM2-4. main applied VAULT_SEED_FILE after EnsureFirstAdmin, so a
// deployment that declares its admins still got the bootstrap account first: a
// super_admin named "admin" behind a password alone. EnsureFirstAdmin mints
// nothing once the table is populated (adminapi's own suite holds that), so the
// property left to hold here is the order main calls the two in.
func TestSeedIsAppliedBeforeTheFirstBootAdmin(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	pos := map[string]token.Pos{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok {
				name := pkg.Name + "." + sel.Sel.Name
				if _, seen := pos[name]; !seen {
					pos[name] = call.Pos()
				}
			}
		}
		return true
	})
	seedAt, bootAt := pos["seed.RunAdmins"], pos["adminapi.EnsureFirstAdmin"]
	if seedAt == token.NoPos || bootAt == token.NoPos {
		t.Fatalf("main.go no longer calls seed.RunAdmins (%v) or adminapi.EnsureFirstAdmin (%v)", seedAt, bootAt)
	}
	if seedAt > bootAt {
		t.Errorf("adminapi.EnsureFirstAdmin (%s) runs before seed.RunAdmins (%s): a seeded deployment "+
			"also gets a password-only bootstrap super_admin", fset.Position(bootAt), fset.Position(seedAt))
	}
}
