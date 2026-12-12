package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
)

// A caller could keep their own requests out of the audit log with one header.
//
// net/http accepts header bytes 0x80-0xFF, the User-Agent went into the
// statement as it arrived, and PostgreSQL refuses a text value that is not
// valid UTF-8 (22021). U+0000 is refused as well, in a text column and in
// jsonb (22P05), and the admin gateway records r.URL.Path -- where %00 decodes
// to exactly that -- in the metadata of a denial. Either way there was no row,
// every call site discarded the error, and nothing counted it: a failed login,
// a successful one, POST /mint, POST /kms/unwrap and the creation of a
// super_admin all completed with nothing in an append-only trail.
//
// clampUserAgent's own comment describes this class for a header that is too
// long. This is the same lost row for a header that is too strange.

const (
	badUA   = "Mozilla/5.0 \xff\xfe"
	nulPath = "/admin/users/\x00/lock"
)

func TestPGText(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain is untouched", "curl/8.4.0", "curl/8.4.0"},
		{"empty is untouched", "", ""},
		{"valid multi-byte is untouched", "日本語 é", "日本語 é"},
		{"invalid bytes become U+FFFD", badUA, "Mozilla/5.0 �"},
		{"NUL becomes U+FFFD", "a\x00b", "a�b"},
		{"both at once", "\x00\xff\x00", "���"},
		{"a truncated rune", "caf\xc3", "caf�"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pgText(tc.in)
			if got != tc.want {
				t.Fatalf("pgText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
				t.Fatalf("pgText(%q) = %q is still not a value a text column takes", tc.in, got)
			}
		})
	}
}

// The clamp and the encoding repair are one step, in that order: repairing
// after the cut could push a value back over the column width.
func TestClampUserAgent_RepairsEncodingBeforeItCuts(t *testing.T) {
	got := clampUserAgent(strings.Repeat("\xff ", 2000))
	if !utf8.ValidString(got) {
		t.Fatal("clamped to invalid UTF-8")
	}
	if n := utf8.RuneCountInString(got); n != userAgentColumn {
		t.Fatalf("rune count = %d, want %d", n, userAgentColumn)
	}
	if got := clampUserAgent(badUA); got != "Mozilla/5.0 �" {
		t.Fatalf("short invalid agent = %q", got)
	}
}

// Metadata is jsonb. encoding/json already turns invalid UTF-8 into U+FFFD, so
// what reaches the column from there is NUL, at any depth and in a key as well
// as a value, and in whatever Go type the call site happened to use.
func TestPGMetadata(t *testing.T) {
	type odd struct {
		Path string `json:"path"`
	}
	in := map[string]interface{}{
		"path":      nulPath,
		"k\x00ey":   "v",
		"roles":     []string{"a\x00", "b"},
		"list":      []interface{}{"x\x00", 7, map[string]interface{}{"deep": "\x00"}},
		"labels":    map[string]string{"a": "\xff\x00"},
		"struct":    odd{Path: nulPath},
		"n":         42,
		"ok":        true,
		"nil":       nil,
		"untouched": "plain",
	}
	out := pgMetadata(in)

	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), `\u0000`) {
		t.Fatalf("a NUL survived into the document jsonb will be handed: %s", raw)
	}
	if out["untouched"] != "plain" || out["n"] != 42 || out["ok"] != true {
		t.Fatalf("clean values were changed: %v", out)
	}
	if out["path"] != "/admin/users/�/lock" {
		t.Fatalf("path = %q", out["path"])
	}
	if _, ok := out["k�ey"]; !ok {
		t.Fatalf("a key carrying NUL was not repaired: %v", out)
	}
	// The entry belongs to the caller, and a batch retry hands it over again.
	if in["path"] != nulPath || in["roles"].([]string)[0] != "a\x00" {
		t.Fatal("the caller's metadata was mutated")
	}
	if pgMetadata(nil) != nil {
		t.Fatal("nil metadata must stay nil, so the column stays NULL")
	}
}

// A metadata value of another type is kept as it is when its JSON holds no NUL,
// and stands as its type name when encoding/json cannot write it at all.
func TestPGJSONValue_OtherTypes(t *testing.T) {
	type note struct{ Text string }
	if got, ok := pgJSONValue(note{Text: "plain"}).(note); !ok || got.Text != "plain" {
		t.Errorf("a clean struct was not kept as it was: %#v", got)
	}
	if got := pgJSONValue(make(chan int)); got != "unencodable chan int" {
		t.Errorf("an unencodable value = %#v, want its type name", got)
	}
}

// pgJSONDepthNode is a pointer-linked metadata value: no map, no slice and no
// cycle, so pgJSONValue's own cases do not take it apart.
type pgJSONDepthNode struct {
	S    string
	Next *pgJSONDepthNode
}

// pgJSONRawDeep writes 6000 levels of JSON itself, so nesting can be split
// between the value's own pointers and a MarshalJSON result.
type pgJSONRawDeep struct{}

func (pgJSONRawDeep) MarshalJSON() ([]byte, error) {
	return []byte(strings.Repeat("[", 6000) + `"a\u0000b"` + strings.Repeat("]", 6000)), nil
}

type pgJSONSplitNode struct {
	Raw  *pgJSONRawDeep   `json:",omitempty"`
	Next *pgJSONSplitNode `json:",omitempty"`
}

// pgJSONValue decodes back only what json.Marshal wrote, so its decode can
// fail only where the two disagree. They share the depth limit: the deepest
// value Marshal writes decodes, one level more is refused by Marshal, and
// nesting that a MarshalJSON result adds is counted with the rest. A value of
// either kind stands as its type name, from the Marshal error.
func TestPGJSONValue_MarshalRefusesWhatTheDecodeWould(t *testing.T) {
	nested := func(levels int) *pgJSONDepthNode {
		v := &pgJSONDepthNode{S: "a\x00b"}
		for i := 0; i < levels; i++ {
			v = &pgJSONDepthNode{Next: v}
		}
		return v
	}

	raw, err := json.Marshal(nested(9999))
	if err != nil {
		t.Fatalf("Marshal at 9999 levels: %v", err)
	}
	var generic interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		t.Errorf("the deepest value Marshal writes does not decode: %v", err)
	}

	deep := nested(10000)
	if _, err := json.Marshal(deep); err == nil || !strings.Contains(err.Error(), "exceeded max depth") {
		t.Errorf("Marshal at 10000 levels: err = %v, want exceeded max depth", err)
	}
	if got := pgJSONValue(deep); got != "unencodable *postgres.pgJSONDepthNode" {
		t.Errorf("a value too deep to write = %.60v, want its type name", got)
	}

	split := &pgJSONSplitNode{Raw: &pgJSONRawDeep{}}
	for i := 0; i < 6000; i++ {
		split = &pgJSONSplitNode{Next: split}
	}
	if _, err := json.Marshal(split); err == nil || !strings.Contains(err.Error(), "exceeded max depth") {
		t.Errorf("Marshal of 6000 + 6000 levels: err = %v, want exceeded max depth", err)
	}
	if got := pgJSONValue(split); got != "unencodable *postgres.pgJSONSplitNode" {
		t.Errorf("a split value too deep to write = %.60v, want its type name", got)
	}
}

// A degraded row keeps every refused value bounded: an oversized metadata
// object is kept as one cut, quoted string instead of its keys, a refused
// column value is cut the same way, and event_type is cut to its column.
func TestDegradedAuditRow_BoundsWhatItKeeps(t *testing.T) {
	e := &model.AuditEntry{
		ID:        "00000000-0000-0000-0000-000000000001",
		EventType: strings.Repeat("e", 150),
		UserAgent: strings.Repeat("u", 600),
		Metadata:  map[string]interface{}{"blob": strings.Repeat("m", 3000)},
	}

	args := degradedAuditRow(e, errors.New("refused"))

	if got := utf8.RuneCountInString(args[2].(string)); got != 100 {
		t.Errorf("event_type kept %d runes, want 100", got)
	}
	out := args[9].(map[string]interface{})
	if _, kept := out["blob"]; kept {
		t.Error("the oversized metadata was kept as keys")
	}
	unquoted := func(v any) string {
		t.Helper()
		s, err := strconv.Unquote(v.(string))
		if err != nil {
			t.Fatalf("not a quoted string: %v", v)
		}
		return s
	}
	if meta := unquoted(out[refusedMetadataKey]); len(meta) != refusedValueLimit || !strings.HasPrefix(meta, `{"blob":"mmm`) {
		t.Errorf("refused metadata kept %d bytes starting %.20q, want %d", len(meta), meta, refusedValueLimit)
	}
	refused := out[refusedColumnsKey].(map[string]string)
	if ua := unquoted(refused["user_agent"]); ua != strings.Repeat("u", refusedValueLimit) {
		t.Errorf("refused user agent kept %d bytes, want %d", len(ua), refusedValueLimit)
	}
}

func auditEncodingRows(t *testing.T, db *DB, id string) (ua string, meta map[string]interface{}, found bool) {
	t.Helper()
	var (
		uaCol *string
		raw   []byte
	)
	err := db.Pool.QueryRow(context.Background(),
		`SELECT user_agent, metadata FROM audit.audit_log WHERE id = $1`, id).Scan(&uaCol, &raw)
	if err != nil {
		return "", nil, false
	}
	if uaCol != nil {
		ua = *uaCol
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatalf("stored metadata is not JSON: %v", err)
		}
	}
	return ua, meta, true
}

// The end of it, against a real PostgreSQL and the real columns.
func TestAuditRepo_InvalidUTF8AndNULStillLand(t *testing.T) {
	svcDocRequireContainerRuntime(t)
	db := svcDocPostgres(t)
	repo := NewAuditRepo(db)
	ctx := context.Background()

	newID := func() string {
		id, err := vaultcrypto.RandomUUID()
		if err != nil {
			t.Fatalf("uuid: %v", err)
		}
		return id
	}

	// Straight at the columns first, so both refusals are shown rather than
	// assumed. If either ever succeeds the server changed and the repair is
	// guarding something that no longer exists.
	_, rawErr := db.Pool.Exec(ctx,
		`INSERT INTO audit.audit_log (id, timestamp, event_type, user_agent) VALUES ($1, $2, $3, $4)`,
		newID(), time.Now(), "login_failure", badUA)
	if rawErr == nil {
		t.Fatal("an invalid UTF-8 user_agent was accepted by the column")
	}
	t.Logf("the text column refuses it: %v", rawErr)
	_, rawErr = db.Pool.Exec(ctx,
		`INSERT INTO audit.audit_log (id, timestamp, event_type, metadata) VALUES ($1, $2, $3, $4)`,
		newID(), time.Now(), "admin_authz_denied", map[string]interface{}{"path": nulPath})
	if rawErr == nil {
		t.Fatal("a NUL inside jsonb was accepted by the column")
	}
	t.Logf("the jsonb column refuses it: %v", rawErr)

	entry := func() *model.AuditEntry {
		return &model.AuditEntry{
			ID:        newID(),
			Timestamp: time.Now(),
			EventType: "admin_authz_denied",
			IP:        "203.0.113.9",
			UserAgent: badUA,
			Metadata: map[string]interface{}{
				"path":   nulPath,
				"method": "POST",
				"roles":  []string{"viewer\x00"},
			},
		}
	}
	check := func(t *testing.T, id string) {
		t.Helper()
		ua, meta, found := auditEncodingRows(t, db, id)
		if !found {
			t.Fatal("no row. A caller can still keep a request out of the audit log by " +
				"choosing its User-Agent or its path.")
		}
		if ua != "Mozilla/5.0 �" {
			t.Errorf("user_agent = %q", ua)
		}
		if meta["path"] != "/admin/users/�/lock" {
			t.Errorf("metadata.path = %q", meta["path"])
		}
		if meta["method"] != "POST" {
			t.Errorf("metadata.method = %q", meta["method"])
		}
	}

	t.Run("Insert", func(t *testing.T) {
		e := entry()
		if err := repo.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		check(t, e.ID)
		if e.UserAgent != badUA || e.Metadata["path"] != nulPath {
			t.Error("Insert mutated the caller's entry")
		}
	})

	t.Run("InsertBatch", func(t *testing.T) {
		a, b := entry(), entry()
		if err := repo.InsertBatch(ctx, []*model.AuditEntry{a, b}); err != nil {
			t.Fatalf("InsertBatch: %v", err)
		}
		check(t, a.ID)
		check(t, b.ID)
	})

	// Anything else the columns refuse: an address longer than VARCHAR(45), a
	// device id that is not a UUID. The row is worth more than its optional
	// columns, so it lands without them and says what it could not hold.
	t.Run("a value a column refuses does not cost the row", func(t *testing.T) {
		e := entry()
		e.UserAgent = "curl/8.4.0"
		e.Metadata = map[string]interface{}{"reason": "x"}
		e.IP = "[fe80:0000:0000:0000:0202:b3ff:fe1e:8329%enp0s31f6]:54321"
		e.DeviceID = "not-a-uuid"
		if err := repo.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		_, meta, found := auditEncodingRows(t, db, e.ID)
		if !found {
			t.Fatal("no row")
		}
		if meta["audit_degraded"] != true {
			t.Fatalf("the row does not say it was degraded: %v", meta)
		}
		if meta["reason"] != "x" {
			t.Errorf("the original metadata was lost: %v", meta)
		}
		orig, _ := meta["audit_refused_columns"].(map[string]interface{})
		if orig["device_id"] != `"not-a-uuid"` {
			t.Errorf("the refused values were not kept: %v", meta)
		}
	})
}

// The same header on the two other tables that store it. A device row that
// fails to insert leaves a session with no device, and an admin session that
// fails to insert is a login that answers 500 to a header.
func TestDeviceAndAdminSession_InvalidUTF8UserAgentStillLands(t *testing.T) {
	svcDocRequireContainerRuntime(t)
	db := svcDocPostgres(t)
	ctx := context.Background()

	const userID = "0b9c6f0e-6d58-4f0b-9c11-3f2a5d7e8a01"
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO auth.users (id, email) VALUES ($1, 'enc-owner@vault42.test')`, userID); err != nil {
		t.Fatalf("create user: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	dev := &model.Device{
		ID:              "0b9c6f0e-6d58-4f0b-9c11-3f2a5d7e8a02",
		UserID:          userID,
		FingerprintHash: "fp-enc",
		FriendlyName:    "Unknown \xff\x00",
		IP:              "203.0.113.9",
		UserAgent:       badUA,
		LastSeenAt:      &now,
		FirstSeenAt:     now,
		CreatedAt:       now,
	}
	devices := NewDeviceRepo(db)
	if err := devices.Create(ctx, dev); err != nil {
		t.Fatalf("device Create: %v", err)
	}
	got, err := devices.GetByID(ctx, dev.ID)
	if err != nil || got == nil {
		t.Fatalf("device read back: %v, %v", got, err)
	}
	if got.UserAgent != "Mozilla/5.0 �" {
		t.Errorf("device user_agent = %q", got.UserAgent)
	}
	if err := devices.UpdateFriendlyName(ctx, dev.ID, dev.UserID, "Laptop \x00"); err != nil {
		t.Errorf("UpdateFriendlyName: %v", err)
	}

	const adminID = "0b9c6f0e-6d58-4f0b-9c11-3f2a5d7e8a03"
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO auth.admin_users (id, username, password_hash, role)
		 VALUES ($1, 'enc-admin', 'x', (SELECT role FROM auth.admin_roles LIMIT 1))`, adminID); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := NewAdminSessionRepo(db).Create(ctx, &model.AdminSession{
		ID:        "0b9c6f0e-6d58-4f0b-9c11-3f2a5d7e8a04",
		AdminID:   adminID,
		TokenHash: "h",
		IP:        "127.0.0.1",
		UserAgent: badUA,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("admin session Create: %v", err)
	}
}
