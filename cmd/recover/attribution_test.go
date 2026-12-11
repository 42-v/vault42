package main

import (
	"strings"
	"testing"
)

// M-15 / DATA-4: the sealing key is public, so a row anyone with INSERT on the
// escrow log seals itself decrypts as "bound". It used to come out looking like
// a verified erasure: a victim's user id bound to an attacker's address and
// admin roles. It must now come out as attribution=unverified, with the reason,
// and --require-verified must leave it out, while a genuine record stays
// verified.
func TestM15ForgedEscrowIsReportedUnverified(t *testing.T) {
	const victim = "victim@example.invalid"
	genuine := goodRow(t, victim)

	// The DATA-4 forgery: a fresh row of the attacker's choosing, sealed with
	// the public key, naming the victim's user id with the attacker's address.
	forged := bareRow("attacker@evil.example")
	forged.payload = sealTo(t, &escrowKey.PublicKey,
		escrowJSONFor(t, userIDFor(victim), "attacker@evil.example", "", []string{"admin"}),
		bindingFor("attacker@evil.example"))

	unclaimed := forged
	unclaimed.claimedFor, unclaimed.subjectDeleted, unclaimed.subjectEmail = nil, nil, nil

	// Written by somebody else's erasure: the attacker erased an account of its own
	// with this escrow row, which names the victim.
	other := forged
	otherID := userIDFor("attacker@evil.example")
	other.claimedFor = &otherID

	// Claimed for the victim, but the victim's account is live.
	live := forged
	victimID, notDeleted := userIDFor(victim), false
	live.claimedFor, live.subjectDeleted = &victimID, &notDeleted

	// Claimed for the victim and tombstoned, but not with the victim's erasure
	// address.
	untombed := forged
	deleted, someAddress := true, "someone@example.invalid"
	untombed.claimedFor, untombed.subjectDeleted, untombed.subjectEmail = &victimID, &deleted, &someAddress

	cases := []struct {
		name string
		row  escrowRow
		note string
	}{
		{"no erasure wrote it", unclaimed, "no erasure wrote this escrow row"},
		{"written for another account", other, "different account"},
		{"subject not tombstoned", live, "not tombstoned"},
		{"subject without its tombstone address", untombed, "does not hold its erasure tombstone address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o, args := withRows(t, tc.row, genuine)
			got := exercise(t, args, o)
			if got.code != 0 {
				t.Fatalf("exit %d\n%s", got.code, got.stderr)
			}
			recs := records(t, got.stdout)
			if len(recs) != 2 {
				t.Fatalf("got %d records", len(recs))
			}
			if recs[0].Attribution != "unverified" || !strings.Contains(recs[0].AttributionNote, tc.note) {
				t.Errorf("forged record reported attribution=%q note=%q, want unverified / %q",
					recs[0].Attribution, recs[0].AttributionNote, tc.note)
			}
			if recs[1].Attribution != "verified" || recs[1].AttributionNote != "" {
				t.Errorf("genuine record reported attribution=%q note=%q", recs[1].Attribution, recs[1].AttributionNote)
			}
			if !strings.Contains(got.stderr, "1 record(s) are not shown by the database") {
				t.Errorf("stderr does not count the unverified record:\n%s", got.stderr)
			}

			o, args = withRows(t, tc.row, genuine)
			got = exercise(t, append(args, "--require-verified"), o)
			recs = records(t, got.stdout)
			if got.code != 0 || len(recs) != 1 || recs[0].Email != victim || recs[0].Attribution != "verified" {
				t.Fatalf("--require-verified: exit %d records %+v", got.code, recs)
			}
			if strings.Contains(got.stdout, "evil.example") {
				t.Errorf("--require-verified printed the forged record:\n%s", got.stdout)
			}
		})
	}
}
