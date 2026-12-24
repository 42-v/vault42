package postgres

import (
	"context"
	"testing"
	"time"
)

// An unreadable feed has to be an error: an empty or short page reads as
// "nobody else is revoked" to every relying party that polls it.
func TestRevocationFeedRepo_SurfacesDatabaseFailures(t *testing.T) {
	const at = "2026-12-24 12:00:00+00"
	epoch := apPGRule{match: "global_session_epoch", reply: func(string) []byte {
		return append(append(append(
			apRowDesc(apCol{"now", apOIDTimestamptz, 8}, apCol{"valid_after", apOIDTimestamptz, 8}),
			apDataRow(apText(at), nil)...),
			apMsg('C', apCStr("SELECT 1"))...), apReadyIdle()...)
	}}
	subjects := func(tail []byte, row ...*string) apPGRule {
		return apPGRule{match: "FROM auth.users", reply: func(string) []byte {
			out := append(apRowDesc(apTextCol("id"), apCol{"valid_after", apOIDTimestamptz, 8}), apDataRow(row...)...)
			return append(append(out, tail...), apReadyIdle()...)
		}}
	}
	id := apText("11111111-0000-4000-8000-000000000001")

	for name, db := range map[string]*DB{
		"no database": deadPool(t),
		"the listing is refused": apStartPG(t, epoch, apPGRule{match: "FROM auth.users", reply: func(string) []byte {
			return append(apErrorResponse("42501", "permission denied"), apReadyIdle()...)
		}}),
		"a row that does not scan": apStartPG(t, epoch, subjects(apMsg('C', apCStr("SELECT 1")), id, nil)),
		"a stream cut short":       apStartPG(t, epoch, subjects(apErrorResponse("57014", "canceled"), id, apText(at))),
	} {
		t.Run(name, func(t *testing.T) {
			page, err := NewRevocationFeedRepo(db).ListRevoked(context.Background(), time.Minute, "", 10)
			if err == nil || page != nil {
				t.Fatalf("page %v, err %v; want an error and no page", page, err)
			}
		})
	}
}
