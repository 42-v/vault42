package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// L-43 / R2-CRY-1: one row any app role can insert (and nobody can delete) used
// to blind the tool for the whole escrow log. Variant A: deleted_at 'infinity'
// made the pgx scan fail, which was fatal. Variant B: a sealed payload whose
// timestamp JSON cannot express failed the encode, which was fatal too, and it
// sorts first. Each must now cost exactly that row, with exit 3 (incomplete).
func TestL43PoisonedRowCostsOnlyItself(t *testing.T) {
	const genuine = "genuine@example.invalid"

	inf := bareRow("poison-a@example.invalid")
	inf.payload = []byte{0}
	inf.deletedAtInfinity = pgtype.Infinity

	neg := bareRow("poison-c@example.invalid")
	neg.payload = []byte{0}
	neg.deletedAtInfinity = pgtype.NegativeInfinity

	far := goodRow(t, "poison-b@example.invalid")
	far.deletedAt = time.Date(20000, 1, 1, 0, 0, 0, 0, time.UTC)

	for name, poison := range map[string]escrowRow{"infinity": inf, "-infinity": neg, "year 20000": far} {
		t.Run("in memory/"+name, func(t *testing.T) {
			o, args := withRows(t, poison, goodRow(t, genuine))
			got := exercise(t, args, o)
			recs := records(t, got.stdout)
			if got.code != exitIncomplete || len(recs) != 1 || recs[0].Email != genuine {
				t.Fatalf("exit %d, records %+v, want exit 3 and the genuine record\n%s", got.code, recs, got.stderr)
			}
			if !strings.Contains(got.stderr, "skipped a record (id="+poison.id+")") {
				t.Errorf("stderr does not name the poisoned row:\n%s", got.stderr)
			}
		})
		if name == "year 20000" {
			continue // the fake wire encoder cannot express it; pgx decodes it like any other value
		}
		t.Run("through pgx/"+name, func(t *testing.T) {
			srv := &fakePG{rows: []escrowRow{poison, goodRow(t, genuine)}}
			got := runAgainst(t, startFakePG(t, srv))
			recs := records(t, got.stdout)
			if got.code != exitIncomplete || len(recs) != 1 || recs[0].Email != genuine {
				t.Fatalf("exit %d, records %+v, want exit 3 and the genuine record\n%s", got.code, recs, got.stderr)
			}
		})
	}
}

// A fatal run keeps the records it already wrote, as <out>.partial, instead of
// deleting the only recovered copy (L-43). The --out path itself is still gone,
// so a script does not mistake the prefix for the complete set.
func TestL43FatalRunKeepsWrittenRecordsAsPartial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovered.jsonl")
	o := &opened{rows: &fakeRows{
		rows:    []escrowRow{goodRow(t, sampleEmail)},
		iterErr: os.ErrDeadlineExceeded,
	}}
	got := exercise(t, []string{"--key", writeKey(t, escrowKey), "--dsn", "postgres://offline/vault", "--out", path}, o)
	if got.code != 1 {
		t.Fatalf("exit %d, want 1", got.code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the incomplete output is still at --out: %v", err)
	}
	data, err := os.ReadFile(path + ".partial")
	if err != nil || !strings.Contains(string(data), sampleEmail) {
		t.Fatalf("the written records were not kept in %s.partial: %v %q", path, err, data)
	}
	if !strings.Contains(got.stderr, "NOT the complete set") {
		t.Errorf("stderr does not say the kept file is incomplete:\n%s", got.stderr)
	}
}

// When <out>.partial is already taken, nothing there is overwritten and the
// written records stay at --out, which stderr names.
func TestL43FatalRunWithThePartialNameTakenKeepsTheOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovered.jsonl")
	if err := os.WriteFile(path+".partial", []byte("an earlier run's records\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := &opened{rows: &fakeRows{
		rows:    []escrowRow{goodRow(t, sampleEmail)},
		iterErr: os.ErrDeadlineExceeded,
	}}
	got := exercise(t, []string{"--key", writeKey(t, escrowKey), "--dsn", "postgres://offline/vault", "--out", path}, o)
	if got.code != 1 {
		t.Fatalf("exit %d, want 1", got.code)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), sampleEmail) {
		t.Fatalf("the written records were not left at --out: %v %q", err, data)
	}
	if data, _ := os.ReadFile(path + ".partial"); string(data) != "an earlier run's records\n" {
		t.Fatalf("the existing .partial was overwritten: %q", data)
	}
	if !strings.Contains(got.stderr, "it stays at "+path) {
		t.Errorf("stderr does not say where the records stayed:\n%s", got.stderr)
	}
}

// A NULL deleted_at is named as such; the column forbids it, the check does not
// rely on that.
func TestDeletedAtProblemNamesANull(t *testing.T) {
	if got := deletedAtProblem(pgtype.Timestamptz{}); got != "is NULL" {
		t.Fatalf("deletedAtProblem(NULL) = %q, want %q", got, "is NULL")
	}
}
