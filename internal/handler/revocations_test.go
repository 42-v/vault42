package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
)

type fakeRevocationFeed struct {
	page   *model.RevocationPage
	err    error
	window time.Duration
	after  string
	limit  int
}

func (f *fakeRevocationFeed) ListRevoked(_ context.Context, window time.Duration, after string, limit int) (*model.RevocationPage, error) {
	f.window, f.after, f.limit = window, after, limit
	return f.page, f.err
}

func getRevocations(t *testing.T, feed *fakeRevocationFeed, query string) (int, RevocationsResponse, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	NewRevocationsHandler(feed, 15*time.Minute).List(rec, httptest.NewRequest(http.MethodGet, "/revocations"+query, nil))
	raw := rec.Body.String()
	var resp RevocationsResponse
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("body %s: %v", raw, err)
		}
	}
	return rec.Code, resp, raw
}

const (
	revokedA = "11111111-0000-4000-8000-000000000001"
	revokedB = "22222222-0000-4000-8000-000000000002"
	revokedC = "33333333-0000-4000-8000-000000000003"
)

func TestRevocations_ReportsSubjectsAndTheFleetWideInstant(t *testing.T) {
	all := time.Unix(1_700_000_500, 0)
	feed := &fakeRevocationFeed{page: &model.RevocationPage{
		AsOf:      time.Unix(1_700_001_000, 0),
		AllBefore: &all,
		Subjects:  []model.RevokedSubject{{UserID: revokedA, ValidAfter: time.Unix(1_700_000_900, 0)}},
	}}
	code, resp, raw := getRevocations(t, feed, "")
	if code != http.StatusOK {
		t.Fatalf("status = %d %s", code, raw)
	}
	if resp.AsOf != 1_700_001_000 || resp.AllBefore != 1_700_000_500 || resp.WindowSeconds != 960 || resp.Next != "" {
		t.Errorf("response = %+v", resp)
	}
	if len(resp.Revoked) != 1 || resp.Revoked[0] != (RevokedSubject{Subject: revokedA, Before: 1_700_000_900}) {
		t.Errorf("revoked = %+v", resp.Revoked)
	}
	if feed.window != 16*time.Minute {
		t.Errorf("window = %v, want the token lifetime plus a minute: a shorter one drops tokens still valid", feed.window)
	}
}

func TestRevocations_AnEmptyFeedIsAnEmptyArray(t *testing.T) {
	_, _, raw := getRevocations(t, &fakeRevocationFeed{page: &model.RevocationPage{AsOf: time.Unix(1, 0)}}, "")
	if want := `{"as_of":1,"window_seconds":960,"revoked":[]}`; raw != want && raw != want+"\n" {
		t.Errorf("body = %s, want %s", raw, want)
	}
}

func TestRevocations_PagesBySubject(t *testing.T) {
	defer func(n int) { revocationsPageSize = n }(revocationsPageSize)
	revocationsPageSize = 2

	now := time.Unix(1_700_000_000, 0)
	feed := &fakeRevocationFeed{page: &model.RevocationPage{AsOf: now, Subjects: []model.RevokedSubject{
		{UserID: revokedA, ValidAfter: now}, {UserID: revokedB, ValidAfter: now}, {UserID: revokedC, ValidAfter: now},
	}}}
	_, resp, _ := getRevocations(t, feed, "")
	if len(resp.Revoked) != 2 || resp.Next != revokedB || feed.limit != 3 {
		t.Fatalf("first page = %+v (limit %d), want two entries and next = the second", resp, feed.limit)
	}

	feed.page.Subjects = feed.page.Subjects[2:]
	_, resp, _ = getRevocations(t, feed, "?after="+resp.Next)
	if feed.after != revokedB || len(resp.Revoked) != 1 || resp.Next != "" {
		t.Fatalf("last page = %+v (after %q)", resp, feed.after)
	}
}

func TestRevocations_Failures(t *testing.T) {
	feed := &fakeRevocationFeed{page: &model.RevocationPage{}}
	if code, _, _ := getRevocations(t, feed, "?after=not-an-id"); code != http.StatusBadRequest {
		t.Errorf("malformed after = %d, want 400", code)
	}
	if feed.limit != 0 {
		t.Error("a malformed cursor reached the database")
	}
	// An error must not read as "nobody is revoked".
	feed.err = errors.New("db down")
	if code, _, _ := getRevocations(t, feed, ""); code != http.StatusInternalServerError {
		t.Errorf("unreadable feed = %d, want 500", code)
	}
}
