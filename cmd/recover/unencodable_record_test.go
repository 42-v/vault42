package main

import (
	"strings"
	"testing"
)

// A payload is sealed to a public key, so its created_at is whatever the writer
// chose. encoding/json reads an RFC 3339 offset of +24:00 and refuses to write
// one, so such a record decrypts, parses and then cannot be put on a line.
//
// That is that record's failure and nobody else's (L-43): the run names the
// row, counts it, exits incomplete, and still emits every record around it.
func TestRun_ARecordThatCannotBeEncodedIsSkippedNotFatal(t *testing.T) {
	const before, after = "before@example.invalid", "after@example.invalid"
	plain := `{"v":2,"user_id":"user-tz","email":"tz@example.invalid",` +
		`"created_at":"2023-04-05T06:07:08+24:00","roles":["user"],"display_name":"Tz"}`
	bad := bareRow(sampleEmail)
	bad.payload = sealTo(t, &escrowKey.PublicKey, []byte(plain), bindingFor(sampleEmail))

	o, args := withRows(t, goodRow(t, before), bad, goodRow(t, after))
	got := exercise(t, args, o)

	if got.code != exitIncomplete {
		t.Errorf("exit code = %d, want %d: a record was lost and a script has to be told\n%s",
			got.code, exitIncomplete, got.stderr)
	}
	if want := "skipped a record (id=" + bad.id + "): cannot encode it"; !strings.Contains(got.stderr, want) {
		t.Errorf("stderr does not name the row that was skipped (%q):\n%s", want, got.stderr)
	}
	if !strings.Contains(got.stderr, "2 record(s) decrypted, 1 failure(s)") {
		t.Errorf("stderr does not count the record as a failure:\n%s", got.stderr)
	}
	recs := records(t, got.stdout)
	if len(recs) != 2 || recs[0].Email != before || recs[1].Email != after {
		t.Fatalf("recovered %+v, want the records on both sides of the one that was skipped", recs)
	}
	mustNotLeak(t, "stdout", got.stdout, "tz@example.invalid")
}
