package service

import (
	"context"
	"errors"
	"log"
	"time"
)

// ErrAccountErased reports a write that landed after its account was erased, and was
// taken back. The answer to the caller is the one middleware.LiveAccount gives.
var ErrAccountErased = errors.New("account erased")

// AccountLiveCheck reports whether an account can still receive personal data.
type AccountLiveCheck func(ctx context.Context, userID string) (bool, error)

// eraseRaceUndoTimeout bounds looking again and taking a write back, which run after
// the request may already have been cancelled.
const eraseRaceUndoTimeout = 5 * time.Second

// undoIfErased closes the window middleware.LiveAccount leaves open. That check runs before
// the handler, so an erasure can finish between it and the write, and the row then sits on
// a tombstone with nothing coming back to purge it. The erasure scrubs the user row before
// it purges, so looking again after the write means either the purge saw this row or this
// look sees the tombstone.
//
// A check that fails proves nothing, and the account is overwhelmingly likely to be fine,
// so the write stands and the failure is logged. Taking it back could destroy the only copy
// of the user's data on a database hiccup. In the rare case the account really was erased,
// that log line is what says to run the erasure again.
//
// The look and the undo both run on their own context: a client that hung up must not leave
// the row behind. On the request's context a hang-up after the write made the look fail,
// and a failed look keeps the write.
func undoIfErased(ctx context.Context, check AccountLiveCheck, userID, what string, undo func(context.Context) error) error {
	if check == nil {
		return nil
	}
	detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), eraseRaceUndoTimeout)
	defer cancel()
	live, err := check(detached, userID)
	if err != nil {
		log.Printf("ERROR: erasure: could not confirm the account is live after writing %s; "+
			"keeping the write: user=%s: %v", what, userID, err)
		return nil
	}
	if live {
		return nil
	}
	if err := undo(detached); err != nil {
		log.Printf("ERROR: erasure: FAILED to remove %s written after the account was erased; "+
			"run the erasure again: user=%s: %v", what, userID, err)
	}
	return ErrAccountErased
}
