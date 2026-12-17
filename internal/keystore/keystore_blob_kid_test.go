package keystore

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
)

// oracleBlobRepo keeps the one row Upload writes. Every other method of the
// interface is left nil on purpose: Upload of an unnamed blob calls only these.
type oracleBlobRepo struct {
	repository.BlobRepository
	stored *model.Blob
}

func (r *oracleBlobRepo) Create(_ context.Context, b *model.Blob) error {
	r.stored = b
	return nil
}

func (r *oracleBlobRepo) GetQuota(context.Context, string) (*model.BlobQuota, error) {
	return &model.BlobQuota{}, nil
}

// scriptedKeyPool is keystoreTruncatedPool with a result set that ends
// normally (CommandComplete instead of an error).
func scriptedKeyPool(t *testing.T, rows [][][]byte) *pgxpool.Pool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fields := []pgproto3.FieldDescription{
		keystoreField("kid", keystoreOIDVarchar),
		keystoreField("private_key", keystoreOIDBytea),
		keystoreField("public_key", keystoreOIDBytea),
		keystoreField("algorithm", keystoreOIDVarchar),
		keystoreField("status", keystoreOIDVarchar),
		keystoreField("created_at", keystoreOIDTimestamptz),
		keystoreField("retired_at", keystoreOIDTimestamptz),
		keystoreField("expires_at", keystoreOIDTimestamptz),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveScriptedKeys(conn, fields, rows)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, "postgres://scripted:scripted@"+ln.Addr().String()+"/scripted?sslmode=disable")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("connect to the scripted backend: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_ = ln.Close()
	})
	return pool
}

func serveScriptedKeys(conn net.Conn, fields []pgproto3.FieldDescription, rows [][][]byte) {
	defer conn.Close()
	be := pgproto3.NewBackend(conn, conn)
	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for _, p := range [][2]string{
		{"server_version", "16.0"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"TimeZone", "UTC"},
		{"standard_conforming_strings", "on"},
		{"integer_datetimes", "on"},
	} {
		be.Send(&pgproto3.ParameterStatus{Name: p[0], Value: p[1]})
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := be.Flush(); err != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch msg.(type) {
		case *pgproto3.Parse:
			be.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			be.Send(&pgproto3.ParameterDescription{})
			be.Send(&pgproto3.RowDescription{Fields: fields})
		case *pgproto3.Bind:
			be.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			for _, row := range rows {
				be.Send(&pgproto3.DataRow{Values: row})
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT")})
		case *pgproto3.Sync:
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if err := be.Flush(); err != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		}
	}
}

// flatHistogramPayload wraps a PEM block in filler chosen so that every byte value
// occurs equally often in the whole upload. Huffman coding then saves nothing,
// so compress/flate emits a stored block and the PEM text survives compression
// byte for byte. The filler order comes from a fixed xorshift, not from a
// random source: nothing here needs to be secret.
func flatHistogramPayload(pemBlock []byte) []byte {
	core := append([]byte{'\n'}, pemBlock...)
	var count [256]int
	peak := 0
	for _, b := range core {
		count[b]++
		if count[b] > peak {
			peak = count[b]
		}
	}
	var filler []byte
	for v := 0; v < 256; v++ {
		for i := count[v]; i < peak; i++ {
			filler = append(filler, byte(v))
		}
	}
	x := uint32(0x9e3779b9)
	for i := len(filler) - 1; i > 0; i-- {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		j := int(x % uint32(i+1))
		filler[i], filler[j] = filler[j], filler[i]
	}
	out := make([]byte, 0, len(core)+len(filler))
	out = append(out, filler[:64]...)
	out = append(out, core...)
	out = append(out, filler[64:]...)
	return out
}

// V42C-1. The blob store seals caller-supplied bytes under the master key that
// seals signing keys, so an ordinary POST /user/blobs used to be an encryption
// oracle for a signing-key row: anyone with SQL as vault_app copied the blob's
// data_enc into auth.signing_keys under the kid "<blob id>:<pseudonym>" (the
// blob's own associated data) with a public key of their own, and Refresh
// published it. Two checks now refuse the row, and each is pinned on its own:
// the kid has to be derived from the row's public key, and the plaintext has to
// be one PEM block with nothing around it.
func TestRefreshRefusesASigningKeyRowSealedAsABlob(t *testing.T) {
	ctx := context.Background()

	// The server's secrets. The attacker never reads either.
	masterKey := bytes.Repeat([]byte{0x5a}, 32)
	hmacSecret := bytes.Repeat([]byte{0x3c}, 32)

	// The vault's own active key, sealed exactly as Import seals it.
	genuine, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	genuineKID := vaultcrypto.KIDFromPublicKey(&genuine.PublicKey)
	genuinePEM, err := vaultcrypto.MarshalSigningKeyPEM(genuine)
	if err != nil {
		t.Fatal(err)
	}
	genuineEnc, err := vaultcrypto.Encrypt(genuinePEM, masterKey, []byte(genuineKID))
	if err != nil {
		t.Fatal(err)
	}
	genuinePub, err := x509.MarshalPKIXPublicKey(&genuine.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	// The attacker's key. Whether flate stores the payload verbatim depends on
	// the key's bytes, so keys are drawn until the compression the blob service
	// applies keeps the PEM intact and the blob ciphertext really does open to a
	// usable key. Most draws do; a run that finds none is a broken fixture.
	var (
		attacker    *rsa.PrivateKey
		attackerPEM []byte
		payload     []byte
	)
	for attempt := 0; attacker == nil; attempt++ {
		if attempt == 32 {
			t.Fatal("flate compressed every one of 32 payloads; the fixture no longer produces a stored block")
		}
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pemData, err := vaultcrypto.MarshalSigningKeyPEM(k)
		if err != nil {
			t.Fatal(err)
		}
		p := flatHistogramPayload(pemData)
		var deflated bytes.Buffer
		fw, _ := flate.NewWriter(&deflated, flate.BestCompression)
		_, _ = fw.Write(p)
		_ = fw.Close()
		if bytes.Contains(deflated.Bytes(), pemData) {
			attacker, attackerPEM, payload = k, pemData, p
		}
	}
	attackerPub, err := x509.MarshalPKIXPublicKey(&attacker.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	genuineRow := [][]byte{
		[]byte(genuineKID), genuineEnc, genuinePub, []byte("RS256"), []byte("active"),
		keystoreTimestamptz(now.Add(-time.Hour)), nil, nil,
	}
	retiredRow := func(kid string, enc []byte) [][]byte {
		return [][]byte{
			[]byte(kid), enc, attackerPub, []byte("RS256"), []byte("retired"),
			keystoreTimestamptz(now.Add(-time.Minute)), keystoreTimestamptz(now.Add(-time.Minute)),
			keystoreTimestamptz(now.Add(24 * time.Hour)),
		}
	}
	published := func(t *testing.T, rows [][][]byte) map[string]*rsa.PublicKey {
		t.Helper()
		ks, err := New(scriptedKeyPool(t, rows), masterKey, time.Hour)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := ks.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		pubs := ks.AllPublicKeys()
		if pubs[genuineKID] == nil {
			t.Fatalf("the vault's own key %q did not load", genuineKID)
		}
		return pubs
	}

	t.Run("a blob ciphertext under the blob's own kid", func(t *testing.T) {
		// As an ordinary signed-in user, through the real BlobService.
		repo := &oracleBlobRepo{}
		blobs := service.NewBlobService(repo, masterKey, hmacSecret, service.BlobConfig{
			MaxBlobSize:     10 * 1024 * 1024, // the shipped default
			MaxBlobsPerUser: 50,
			QuotaBytes:      10 * 1024 * 1024,
		})
		if _, err := blobs.Upload(ctx, "11111111-2222-4333-8444-555555555555", payload, ""); err != nil {
			t.Fatalf("Upload: %v", err)
		}
		forgedKID := repo.stored.ID + ":" + repo.stored.PseudonymID

		pubs := published(t, [][][]byte{genuineRow, retiredRow(forgedKID, repo.stored.DataEnc)})
		if pubs[forgedKID] != nil {
			t.Fatalf("Refresh published kid %q, a blob's associated data, with the attacker's public key", forgedKID)
		}
		if len(pubs) != 1 {
			t.Fatalf("published %d keys, want only the vault's own", len(pubs))
		}
	})

	t.Run("a key wrapped in other bytes under a well-formed kid", func(t *testing.T) {
		// The kid check alone would pass this row: its kid is derived from its
		// public key. What stands in for a future oracle that let its caller
		// choose that associated data is a plaintext with the PEM inside it,
		// and LoadSigningKeyPEM has to refuse it.
		kid := vaultcrypto.KIDFromPublicKey(&attacker.PublicKey)
		enc, err := vaultcrypto.Encrypt(payload, masterKey, []byte(kid))
		if err != nil {
			t.Fatal(err)
		}
		if pubs := published(t, [][][]byte{genuineRow, retiredRow(kid, enc)}); pubs[kid] != nil {
			t.Fatalf("Refresh published kid %q from a plaintext with bytes around its PEM block", kid)
		}
	})

	t.Run("a genuine retired key under the modulus-only kid still loads", func(t *testing.T) {
		// Keys generated before 1.0.0 are filed under a kid hashed from the
		// modulus alone; the check must not drop them from JWKS.
		h := sha256.Sum256(attacker.N.Bytes())
		s := hex.EncodeToString(h[:8])
		legacyKID := s[:8] + "-" + s[8:]
		enc, err := vaultcrypto.Encrypt(attackerPEM, masterKey, []byte(legacyKID))
		if err != nil {
			t.Fatal(err)
		}
		if pubs := published(t, [][][]byte{genuineRow, retiredRow(legacyKID, enc)}); pubs[legacyKID] == nil {
			t.Fatalf("Refresh dropped legacy kid %q", legacyKID)
		}
	})
}
