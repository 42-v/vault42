package service

import (
	"context"
	"errors"
	"testing"
)

func TestUndoIfErased(t *testing.T) {
	boom := errors.New("boom")

	tests := []struct {
		name     string
		check    AccountLiveCheck
		undoErr  error
		wantErr  error
		wantUndo bool
	}{
		{name: "no check configured", check: nil},
		{name: "live", check: func(context.Context, string) (bool, error) { return true, nil }},
		{
			// Taking the write back here could destroy the only copy of the user's data.
			name:  "a check that fails proves nothing",
			check: func(context.Context, string) (bool, error) { return false, boom },
		},
		{
			name:     "erased",
			check:    func(context.Context, string) (bool, error) { return false, nil },
			wantErr:  ErrAccountErased,
			wantUndo: true,
		},
		{
			// The caller is told the same thing: the account is gone either way.
			name:     "erased and the undo fails",
			check:    func(context.Context, string) (bool, error) { return false, nil },
			undoErr:  boom,
			wantErr:  ErrAccountErased,
			wantUndo: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			undone := false
			err := undoIfErased(context.Background(), tt.check, "u1", "a thing", func(context.Context) error {
				undone = true
				return tt.undoErr
			})
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
			if undone != tt.wantUndo {
				t.Errorf("undone = %v, want %v", undone, tt.wantUndo)
			}
		})
	}
}

// A client that hung up on its request must not leave the row behind. The check honours
// its context the way the real one does through the database driver: one that ignored it
// let a look on the request's dead context pass here and fail in production, which keeps
// the write.
func TestUndoIfErasedOutlivesACancelledRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	check := func(c context.Context, _ string) (bool, error) {
		if err := c.Err(); err != nil {
			return false, err
		}
		return false, nil
	}
	var undoCtxErr error
	err := undoIfErased(ctx, check, "u1", "a thing",
		func(undoCtx context.Context) error {
			undoCtxErr = undoCtx.Err()
			return nil
		})

	if !errors.Is(err, ErrAccountErased) {
		t.Errorf("err = %v", err)
	}
	if undoCtxErr != nil {
		t.Errorf("the undo ran on a dead context: %v", undoCtxErr)
	}
}
