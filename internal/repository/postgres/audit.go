package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// AuditRepo implements repository.AuditRepository using PostgreSQL's append-only audit schema.
type AuditRepo struct {
	db *DB
}

// NewAuditRepo creates a new PostgreSQL-backed audit log repository.
func NewAuditRepo(db *DB) *AuditRepo {
	return &AuditRepo{db: db}
}

// actorHex matches a uuid with its punctuation already removed. The columns
// render canonically -- 8-4-4-4-12, lower case -- but that is not what the type
// accepts on input, and the difference is the whole point of this file.
//
// PostgreSQL 8.12 accepts upper case, the canonical form wrapped in braces, and
// hyphens omitted or added after any group of four digits, and normalises every
// one of them to the same sixteen bytes. So `Guid.ToString("N")` -- .NET's
// dashless rendering, and therefore the one a .NET relying party is most likely
// to send -- is a uuid the column already holds, indexes and returns dashed.
// Testing the caller's *shape* would refuse a value the database accepts.
var actorHex = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// canonicalActorUUID renders an id the uuid type would accept in the form the
// column returns, and reports false for one it would not.
//
// It accepts a little more than PostgreSQL does, because it emits the canonical
// form rather than the caller's string: a hyphen in a place the server would
// refuse still leaves 32 hex digits naming a uuid, and what reaches the column
// is the canonical rendering of it either way. Over-acceptance here cannot
// produce a value the column rejects, whereas under-acceptance silently detaches
// a row from its subject, which is the defect this file exists to fix.
func canonicalActorUUID(id string) (string, bool) {
	t := strings.TrimSpace(id)
	if len(t) > 1 && t[0] == '{' && t[len(t)-1] == '}' {
		t = t[1 : len(t)-1]
	}
	t = strings.ToLower(strings.ReplaceAll(t, "-", ""))
	if !actorHex.MatchString(t) {
		return "", false
	}
	return t[0:8] + "-" + t[8:12] + "-" + t[12:16] + "-" + t[16:20] + "-" + t[20:32], true
}

// Keys a rejected actor id is kept under. Prefixed so they cannot collide with
// a key a call site already uses, and named for what they hold.
const (
	rawUserIDKey   = "actor_user_id_raw"
	rawClientIDKey = "actor_client_id_raw"
)

// actorColumns returns the values the actor columns should carry, moving an id
// the uuid type cannot hold into metadata instead of losing the whole row.
//
// user_id and client_id are UUID in the schema (001) and string in the model,
// and three call sites pass a value the caller chose: the submitted client_id
// on a failed client auth, and the asserted subject on /mint and on a service
// document. A non-UUID there does not produce a row with an odd value in it --
// there is no row at all. pgx is not what refuses it: chooseParameterFormatCode
// returns TextFormatCode for any string before the oid is consulted, so the
// value goes out as text and the server's parser is the acceptor. The caller
// then discards the error, correctly, because auditing must never block
// authentication. So
// the events most worth having are the ones most likely to vanish: a credential
// spray sends client_id=admin, not a UUID, which is exactly the case the
// comment above auditClientAuthFailure says the audit exists to catch.
//
// This belongs here rather than in audit.Logger. The constraint is the column's,
// and only this package knows the column. Normalising in the logger would change
// the shape of every AuditEntry in the process to satisfy a rule that applies at
// one boundary, and every mock repository in the test suite would keep accepting
// what the real one rejects -- which is how this survived in the first place.
//
// The claimed value is not discarded. It moves into metadata, which is JSONB and
// takes any string, so the row still records who the caller said they were.
func actorColumns(e *model.AuditEntry) (userID, clientID string, metadata map[string]interface{}) {
	userID, clientID, metadata = e.UserID, e.ClientID, e.Metadata

	userOK, clientOK := true, true
	if userID != "" {
		userID, userOK = canonicalActorUUID(userID)
	}
	if clientID != "" {
		clientID, clientOK = canonicalActorUUID(clientID)
	}
	if userOK && clientOK {
		return userID, clientID, metadata
	}

	// Copied, never mutated: the entry belongs to the caller, and a batch retry
	// must not accumulate keys.
	out := make(map[string]interface{}, len(metadata)+2)
	for k, v := range metadata {
		out[k] = v
	}
	// The claim is kept as the caller wrote it, not as anything normalised it:
	// the point of the key is to record what was asserted.
	if !userOK {
		out[rawUserIDKey] = e.UserID
		userID = ""
	}
	if !clientOK {
		out[rawClientIDKey] = e.ClientID
		clientID = ""
	}
	return userID, clientID, out
}

// auditRow renders an entry as the arguments of the INSERT in Insert and
// InsertBatch.
//
// Every text value goes through pgText and the metadata through pgMetadata, so
// what reaches the server is something its encoding accepts. Nothing here used
// to check: the User-Agent and the request path arrive from the network, a
// value PostgreSQL refuses is a row that does not exist, and an unauthenticated
// caller could pick one. The repair is here rather than in audit.Logger for the
// reason actorColumns gives above: the constraint is the column's.
func auditRow(e *model.AuditEntry) []any {
	userID, clientID, metadata := actorColumns(e)
	return []any{
		e.ID, e.Timestamp, pgText(e.EventType),
		nullStr(userID), nullStr(clientID),
		nullStr(pgText(e.IP)), nullStr(clampUserAgent(e.UserAgent)),
		nullStr(pgText(e.FingerprintHash)), nullStr(pgText(e.DeviceID)),
		pgMetadata(metadata), e.RiskScore,
	}
}

// Keys a degraded row is marked with. Prefixed for the reason rawUserIDKey is.
const (
	degradedKey        = "audit_degraded"
	degradedReasonKey  = "audit_degraded_sqlstate"
	refusedColumnsKey  = "audit_refused_columns"
	refusedMetadataKey = "audit_refused_metadata"
)

// refusedValueLimit bounds each value a degraded row keeps. The values are the
// caller's, and the row that rescues them must not be one the caller can make
// arbitrarily large.
const refusedValueLimit = 512

// quoteRefused renders a value no column would take as printable ASCII, which
// every column takes: Go-quoted, so the bytes that were sent can be read back
// off the row, and bounded.
func quoteRefused(s string) string {
	if len(s) > refusedValueLimit {
		s = s[:refusedValueLimit]
	}
	return strconv.QuoteToASCII(s)
}

// isDataException reports whether the server refused a statement because of a
// value in it: SQLSTATE class 22, which covers an encoding it cannot store
// (22021, 22P05), a string too long for its column (22001) and text that is
// not the column's type (22P02). That is the class a caller can cause by what
// it sends, and the only one a different rendering of the same row can fix.
// An outage, a permission error or a duplicate key is none of these.
func isDataException(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "22")
}

// degradedAuditRow renders an entry the server refused as a row it cannot
// refuse for the same reason.
//
// auditRow repairs what is known to be refusable. This is for what is not
// known: an address longer than VARCHAR(45), a device id that is not a UUID, a
// value some later column constraint rejects. Losing the optional columns is a
// worse row; losing the row is no record that the event happened, which is the
// defect. So the event keeps its id, time, class, score and actors, the
// optional columns are left NULL, and what they held moves into metadata in a
// form that is plain ASCII by construction. The metadata is kept as it was
// when the server would have taken it and as one quoted string when it would
// not, and the row says it was degraded and by which SQLSTATE.
func degradedAuditRow(e *model.AuditEntry, cause error) []any {
	userID, clientID, metadata := actorColumns(e)

	clean := pgMetadata(metadata)
	// No size hint: len(clean) comes from the request, and arithmetic on it in
	// an allocation is what a scanner reads as an overflow. The map is small.
	out := map[string]interface{}{}
	if raw, err := json.Marshal(clean); err != nil || len(raw) > 4*refusedValueLimit {
		// Either unencodable or large enough to be the reason itself.
		out[refusedMetadataKey] = quoteRefused(string(raw))
	} else {
		for k, v := range clean {
			out[k] = v
		}
	}
	refused := map[string]string{}
	for column, value := range map[string]string{
		"event_type":       e.EventType,
		"ip":               e.IP,
		"user_agent":       e.UserAgent,
		"fingerprint_hash": e.FingerprintHash,
		"device_id":        e.DeviceID,
	} {
		if value != "" {
			refused[column] = quoteRefused(value)
		}
	}
	out[refusedColumnsKey] = refused
	out[degradedKey] = true
	var pgErr *pgconn.PgError
	if errors.As(cause, &pgErr) {
		out[degradedReasonKey] = pgErr.Code
	}

	// event_type is NOT NULL and VARCHAR(100). Every production value is a
	// short constant, so the cut only ever applies to a value that was already
	// wrong.
	eventType := []rune(pgText(e.EventType))
	if len(eventType) > 100 {
		eventType = eventType[:100]
	}
	return []any{
		e.ID, e.Timestamp, string(eventType),
		nullStr(userID), nullStr(clientID),
		nil, nil, nil, nil,
		out, e.RiskScore,
	}
}

// Insert writes a single entry to the audit.audit_log table.
//
// A row the server refuses for a value in it is offered once more without the
// optional columns; see degradedAuditRow. The first error is the one reported
// if the second attempt fails as well.
func (r *AuditRepo) Insert(ctx context.Context, entry *model.AuditEntry) error {
	args := auditRow(entry)
	var first error
	for {
		_, err := r.db.Pool.Exec(ctx, `
		INSERT INTO audit.audit_log (id, timestamp, event_type, user_id, client_id, ip, user_agent, fingerprint_hash, device_id, metadata, risk_score)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			args...,
		)
		if err == nil {
			return nil
		}
		if first != nil || !isDataException(err) {
			if first == nil {
				first = err
			}
			return fmt.Errorf("insert audit entry: %w", first)
		}
		first = err
		args = degradedAuditRow(entry, err)
	}
}

// InsertBatch writes multiple entries to the audit log within a single transaction.
//
// It does not degrade a refused row itself: a failed statement aborts the
// transaction, so there is nothing to retry inside it. The batch fails, and
// audit.Logger then offers each entry to Insert on its own, which does.
func (r *AuditRepo) InsertBatch(ctx context.Context, entries []*model.AuditEntry) error {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit batch tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // rollback after commit is a no-op

	for _, e := range entries {
		_, err := tx.Exec(ctx, `
			INSERT INTO audit.audit_log (id, timestamp, event_type, user_id, client_id, ip, user_agent, fingerprint_hash, device_id, metadata, risk_score)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			auditRow(e)...,
		)
		if err != nil {
			return fmt.Errorf("insert audit batch entry: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit batch tx: %w", err)
	}
	return nil
}

// Query retrieves audit log entries matching the given filter. Results are ordered by timestamp descending
// and capped at 1000 entries to prevent memory exhaustion.
func (r *AuditRepo) Query(ctx context.Context, filter repository.AuditFilter) ([]*model.AuditEntry, error) {
	var conditions []string
	var args []interface{}
	argIdx := 1

	if filter.UserID != "" {
		conditions = append(conditions, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, filter.UserID)
		argIdx++
	}
	if filter.EventType != "" {
		conditions = append(conditions, fmt.Sprintf("event_type = $%d", argIdx))
		args = append(args, filter.EventType)
		argIdx++
	}
	if filter.Since != nil {
		conditions = append(conditions, fmt.Sprintf("timestamp >= $%d", argIdx))
		args = append(args, *filter.Since)
		argIdx++
	}
	if filter.Until != nil {
		conditions = append(conditions, fmt.Sprintf("timestamp <= $%d", argIdx))
		args = append(args, *filter.Until)
		argIdx++
	}
	// Zero is absence, matching the field's contract: risk_score >= 0 is every
	// row, so emitting the predicate for an unset filter would put a clause in
	// the plan that selects nothing out and reads as though it did.
	if filter.MinRiskScore > 0 {
		conditions = append(conditions, fmt.Sprintf("risk_score >= $%d", argIdx))
		args = append(args, filter.MinRiskScore)
		argIdx++
	}
	// The exclusion goes in the WHERE rather than over the returned rows, so
	// that the LIMIT below counts entries the caller is actually given. The
	// field's contract in repository.AuditFilter says why that distinction is
	// the whole feature.
	//
	// One clause carrying the whole set rather than one clause per prefix: the
	// predicate then has a single shape whatever the caller passes, and the
	// prefixes stay a single bound parameter instead of becoming part of the
	// query text's length.
	//
	// starts_with rather than LIKE 'prefix%': every prefix a caller has reason
	// to pass here contains an underscore, and LIKE would read that underscore
	// as a single-character wildcard. 'admin_%' would then also exclude
	// administrator_login, and a pattern that over-matches in a withholding
	// filter is the kind of bug that hides for a release because it errs quiet.
	// The array is cast rather than left to inference, because the argument is
	// consumed by a function here rather than compared to a column that would
	// have fixed its type.
	if len(filter.ExcludeEventTypePrefixes) > 0 {
		conditions = append(conditions, fmt.Sprintf("NOT EXISTS (SELECT 1 FROM unnest($%d::text[]) AS blocked(prefix) WHERE starts_with(event_type, blocked.prefix))", argIdx))
		args = append(args, filter.ExcludeEventTypePrefixes)
		argIdx++
	}

	query := "SELECT id, timestamp, event_type, COALESCE(user_id::text,''), COALESCE(client_id::text,''), COALESCE(ip,''), COALESCE(user_agent,''), COALESCE(fingerprint_hash,''), COALESCE(device_id::text,''), metadata, risk_score FROM audit.audit_log"
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY timestamp DESC"

	// Cap LIMIT to prevent memory exhaustion; use parameterized values
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query += fmt.Sprintf(" LIMIT $%d", argIdx)
	args = append(args, limit)
	argIdx++

	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argIdx)
		args = append(args, filter.Offset)
		// argIdx not read after this point; intentional terminal append.
	}

	rows, err := r.db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit: %w", err)
	}
	defer rows.Close()

	var entries []*model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.EventType, &e.UserID, &e.ClientID,
			&e.IP, &e.UserAgent, &e.FingerprintHash, &e.DeviceID, &e.Metadata, &e.RiskScore); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		entries = append(entries, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scan audit entries: %w", err)
	}
	return entries, nil
}

// CountByUser returns the total number of audit entries held for a user,
// unaffected by the LIMIT that Query applies.
func (r *AuditRepo) CountByUser(ctx context.Context, userID string) (int, error) {
	var count int
	if err := r.db.Pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit.audit_log WHERE user_id = $1", userID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count audit entries for user: %w", err)
	}
	return count, nil
}

// auditRetentionLockKey is the advisory-lock key the retention sweep serializes
// on. Arbitrary but fixed: every replica must pick the same number.
const auditRetentionLockKey int64 = 4242

// CleanupLocked runs Cleanup under a transaction-scoped advisory lock, and
// reports acquired=false when another replica is already sweeping.
//
// audit.cleanup_old_entries() does ALTER TABLE ... DISABLE TRIGGER, which takes
// an ACCESS EXCLUSIVE lock on audit.audit_log and briefly drops the append-only
// guard. Every replica running that on its own timer would pile up on the lock,
// stall audit inserts across the fleet, and widen the window in which the
// append-only trigger is off. One sweeper at a time is enough — the work is
// idempotent, so a replica that loses the lock simply skips this round.
func (r *AuditRepo) CleanupLocked(ctx context.Context, olderThan time.Time) (deleted int64, acquired bool, err error) {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("cleanup audit entries: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op once committed

	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", auditRetentionLockKey).Scan(&acquired); err != nil {
		return 0, false, fmt.Errorf("cleanup audit entries: lock: %w", err)
	}
	if !acquired {
		return 0, false, nil
	}

	interval := time.Since(olderThan)
	if err := tx.QueryRow(ctx,
		"SELECT audit.cleanup_old_entries($1::interval, $2)",
		fmt.Sprintf("%d seconds", int(interval.Seconds())), auditCleanupBatch,
	).Scan(&deleted); err != nil {
		return 0, true, fmt.Errorf("cleanup audit entries: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, true, fmt.Errorf("cleanup audit entries: commit: %w", err)
	}
	return deleted, true, nil
}

// auditCleanupBatch is the shared bound, declared on the repository interface so
// the sweeper that loops over this call agrees with it.
const auditCleanupBatch = repository.AuditCleanupBatch

// Cleanup removes audit entries older than the given time using the
// audit.cleanup_old_entries() SECURITY DEFINER function.
func (r *AuditRepo) Cleanup(ctx context.Context, olderThan time.Time) (int64, error) {
	interval := time.Since(olderThan)
	var deleted int64
	err := r.db.Pool.QueryRow(ctx,
		"SELECT audit.cleanup_old_entries($1::interval)",
		fmt.Sprintf("%d seconds", int(interval.Seconds())),
	).Scan(&deleted)
	if err != nil {
		return 0, fmt.Errorf("cleanup audit entries: %w", err)
	}
	return deleted, nil
}
