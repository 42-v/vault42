// Package metrics provides Prometheus-compatible metrics exposition for The Vault.
// Metrics are served in Prometheus text exposition format (text/plain; version=0.0.4)
// at GET /metrics when VAULT_METRICS_ENABLED=true. No external dependencies.
package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Collector aggregates operational metrics from various subsystems and exposes
// them in Prometheus text exposition format via its HTTP handler.
type Collector struct {
	// Argon2 accessors (set from crypto package)
	argon2Active        func() int64
	argon2Rejected      func() int64
	argon2MaxConcurrent func() int

	// Queue depth and cumulative wait, set separately by SetArgon2Queue.
	//
	// They are the early-warning half of the argon2 signal: active and rejected
	// only move once the semaphore is full and work is being refused, whereas
	// these rise as soon as callers start queueing, which is when logins start
	// getting slower. The commit that added the counters in internal/crypto
	// wrote that the mean wait "is the number an alert should be written
	// against", and then no collector read either of them.
	argon2Waiting   func() int64
	argon2WaitNanos func() int64
	hibpShed        func() uint64

	// Auth counters
	loginAttempts   atomic.Int64
	loginSuccess    atomic.Int64
	loginFailed     atomic.Int64
	tokensIssued    atomic.Int64
	tokensRefreshed atomic.Int64

	// refreshReplays counts refresh tokens presented after they were already
	// spent. It is kept apart from tokensRefreshed for the reason the mint
	// counters below are kept apart from tokensIssued: a rotation that
	// succeeded and a rotation refused because the credential turned up in two
	// hands are opposite outcomes, and summing them would put the signal an
	// operator wants to page on inside the number that rises with ordinary
	// traffic. There is no scrape-side way back out of that sum.
	refreshReplays atomic.Int64

	// refreshFamilyRevokeFailures counts refresh-token families a refused
	// rotation set out to revoke and could not. The refusal stands either way;
	// what this measures is families that stayed live after the service decided
	// they should die, which an ignored error used to make invisible.
	refreshFamilyRevokeFailures atomic.Int64

	// Mint counters are kept apart from the token counters above on purpose: a
	// minted token asserts a subject vault42 never authenticated, so folding it
	// into vault_tokens_issued_total would hide the one number an operator most
	// wants to alert on.
	mintIssued   atomic.Int64
	mintRejected atomic.Int64

	svcDocWrites  atomic.Int64
	svcDocReads   atomic.Int64
	svcDocRejects atomic.Int64
}

// The audit drop tallies are package level, unlike every counter above, because
// of where the audit logger sits in startup. It is built before the collector
// exists and is handed to the auth service, the honeypot alerter and the admin
// API, none of which hold a collector, so giving it one would mean threading a
// collector through every one of those call sites for a figure that is
// process-wide anyway. The argon2 counters in crypto are package level for the
// same reason and are read here through accessor functions instead.
//
// They are kept here rather than read out of internal/audit so this package
// keeps importing nothing from the rest of vault42. That is what lets any
// subsystem report into it without risking the import cycle the argon2
// accessors exist to avoid.
//
// Two series rather than one. Both mean audit records were lost, but they are
// lost at different stages, by different causes, and are fixed by different
// people. A full buffer means the process is producing events faster than the
// flush interval drains them: the store is healthy and the answer is a larger
// VAULT_AUDIT_BUFFER_SIZE, a shorter flush interval or load shedding. A drop at
// flush means the store rejected a batch and the retry had nowhere to put it:
// the answer is to fix the database, and every lost entry had already been
// reported to its caller as written. Summing them produces a number that pages
// the wrong team half the time.
var (
	auditBufferFull    atomic.Int64
	auditEventsDropped atomic.Int64
	auditWriteFailures atomic.Int64
	securityAlerts     atomic.Int64
	backgroundPanics   atomic.Int64
	unreadForwarding   atomic.Int64
	overrideRefused    atomic.Int64
)

// RecordAuditWriteFailure counts one audit entry the store refused on a
// synchronous write.
//
// A third series, not a third meaning for one of the two above. Those count
// what the buffer lost; this counts what never reached a buffer, which is
// every entry in the default configuration (flush interval 0) and every
// critical or required entry in the buffered one. It did not exist, and the
// call sites discard the error, so a store refusing every audit insert was
// indistinguishable from a healthy one from outside the process.
func RecordAuditWriteFailure() { auditWriteFailures.Add(1) }

// RecordBackgroundPanic counts a panic recovered on a goroutine that serves no
// request: a deferred job or the audit flush loop. net/http recovers a panic on
// a request goroutine; nothing recovers one anywhere else, and an unrecovered
// panic on any goroutine ends the process. The worker survives and this counts
// the job that did not.
func RecordBackgroundPanic() { backgroundPanics.Add(1) }

// RecordUnreadForwardingHeader counts a request that carried X-Forwarded-For,
// X-Real-IP or Forwarded while TRUSTED_PROXIES named no proxy. On a vault42
// that really is the first hop this stays near zero. A steady rate means a
// proxy is in front of it and every client is being limited and locked out as
// one address.
func RecordUnreadForwardingHeader() { unreadForwarding.Add(1) }

// RecordEmailOverrideRefused counts a message whose template override, per-app
// or a file from the templates directory, the send-time guard refused. The
// recipient got the built-in template; any non-zero rate means an override the
// operator configured is not being sent.
func RecordEmailOverrideRefused() { overrideRefused.Add(1) }

// EmailOverrideRefusedCount reads the counter behind vault_email_override_refused_total.
func EmailOverrideRefusedCount() int64 { return overrideRefused.Load() }

// RecordAuditBufferFull counts an audit event that arrived to a full in-memory
// buffer. Critical event types are written straight to the store instead of
// being discarded, so this is an upper bound on what was lost at enqueue rather
// than the loss itself.
func RecordAuditBufferFull() { auditBufferFull.Add(1) }

// RecordAuditEventsDropped counts buffered audit entries discarded either
// because a rejected batch would not fit back into the buffer, or because the
// store refused them individually while it was accepting others and retrying
// them would wedge the flush loop. Every one is a hole in the audit trail,
// which has no second copy.
func RecordAuditEventsDropped(n int64) {
	if n > 0 {
		auditEventsDropped.Add(n)
	}
}

// RecordSecurityAlert counts one alert raised by internal/alert.
//
// It is package level for the same reason the two counters above are: the
// detector is built beside the audit logger, before the collector exists, and
// the figure is process-wide anyway.
//
// A counter is the second half of the delivery decision. The alert itself is a
// log record, which is what an operator reads; this is what their monitoring
// alerts on when nobody is reading, and it is the one signal a deployment can
// page on without parsing text.
func RecordSecurityAlert() { securityAlerts.Add(1) }

// NewCollector creates a new metrics collector. The argon2 accessor functions
// are passed in to avoid a circular import between crypto and metrics.
func NewCollector(argon2Active, argon2Rejected func() int64, argon2MaxConcurrent func() int) *Collector {
	return &Collector{
		argon2Active:        argon2Active,
		argon2Rejected:      argon2Rejected,
		argon2MaxConcurrent: argon2MaxConcurrent,
	}
}

// SetHIBPShed wires the breach-check shed counter.
//
// Separate from NewCollector for the reason SetArgon2Queue is, and nil-tolerant
// for the same one: a collector built without it reports zero rather than
// panicking on the scrape.
//
// This number matters more than most. The breach check fails open, so a shed
// call is a breached password that was accepted, and from outside the process a
// deployment shedding every call looks exactly like one where no user has ever
// chosen a breached password. Only the counter separates them.
func (c *Collector) SetHIBPShed(shed func() uint64) { c.hibpShed = shed }

// SetArgon2Queue wires the queue-depth accessors.
//
// Separate from NewCollector so that adding a signal does not rewrite every
// caller that never had one, and nil-tolerant so a collector built without it
// reports zero rather than panicking on the scrape.
func (c *Collector) SetArgon2Queue(waiting, waitNanos func() int64) {
	c.argon2Waiting = waiting
	c.argon2WaitNanos = waitNanos
}

// counterOrZero reads an optional unsigned accessor.
func counterOrZero(f func() uint64) uint64 {
	if f == nil {
		return 0
	}
	return f()
}

// gaugeOrZero reads an optional accessor.
func gaugeOrZero(f func() int64) int64 {
	if f == nil {
		return 0
	}
	return f()
}

// RecordLoginAttempt increments the login attempts counter.
func (c *Collector) RecordLoginAttempt() { c.loginAttempts.Add(1) }

// RecordLoginSuccess increments the login success counter.
func (c *Collector) RecordLoginSuccess() { c.loginSuccess.Add(1) }

// RecordLoginFailed increments the login failure counter.
func (c *Collector) RecordLoginFailed() { c.loginFailed.Add(1) }

// RecordTokenIssued increments the token issuance counter.
func (c *Collector) RecordTokenIssued() { c.tokensIssued.Add(1) }

// RecordTokenRefreshed increments the token refresh counter.
func (c *Collector) RecordTokenRefreshed() { c.tokensRefreshed.Add(1) }

// RecordRefreshTokenReplayed counts a refresh token presented after it was
// already spent, which is single-use rotation catching a stolen family. Any
// non-zero rate is a session credential in more than one pair of hands: the
// audit row beside it (audit.RefreshTokenReplayed) names the family and raises
// an alert on the first occurrence, and this is the figure a deployment's own
// monitoring can page on without parsing the audit log.
func (c *Collector) RecordRefreshTokenReplayed() { c.refreshReplays.Add(1) }

// RecordRefreshFamilyRevokeFailed counts a refresh-token family that a refused
// rotation (replay, fingerprint anomaly, account state, session lifetime or
// inactivity) tried to revoke and the store did not. Each one is a family that
// stays live after the service decided it should not.
func (c *Collector) RecordRefreshFamilyRevokeFailed() { c.refreshFamilyRevokeFailures.Add(1) }

// RecordMintIssued counts a token signed for a caller-asserted subject.
func (c *Collector) RecordMintIssued() { c.mintIssued.Add(1) }

// RecordMintRejected counts a mint refused by policy. A sustained rise here is
// a misconfigured caller or someone probing the allow-lists.
func (c *Collector) RecordMintRejected() { c.mintRejected.Add(1) }

// RecordSvcDocWrite counts a stored service document.
func (c *Collector) RecordSvcDocWrite() { c.svcDocWrites.Add(1) }

// RecordSvcDocRead counts a served service document.
func (c *Collector) RecordSvcDocRead() { c.svcDocReads.Add(1) }

// RecordSvcDocRejected counts a document refused on validation, quota or scope.
func (c *Collector) RecordSvcDocRejected() { c.svcDocRejects.Add(1) }

// Handler returns an http.HandlerFunc that serves Prometheus text exposition format.
func (c *Collector) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)

		// Argon2 metrics
		fmt.Fprintf(w, "# HELP vault_argon2_active Current number of in-flight argon2id operations.\n")
		fmt.Fprintf(w, "# TYPE vault_argon2_active gauge\n")
		fmt.Fprintf(w, "vault_argon2_active %d\n", c.argon2Active())

		fmt.Fprintf(w, "# HELP vault_argon2_max Maximum concurrent argon2id operations (semaphore capacity).\n")
		fmt.Fprintf(w, "# TYPE vault_argon2_max gauge\n")
		fmt.Fprintf(w, "vault_argon2_max %d\n", c.argon2MaxConcurrent())

		fmt.Fprintf(w, "# HELP vault_argon2_rejected_total Total argon2id requests rejected due to semaphore saturation.\n")
		fmt.Fprintf(w, "# TYPE vault_argon2_rejected_total counter\n")
		fmt.Fprintf(w, "vault_argon2_rejected_total %d\n", c.argon2Rejected())

		fmt.Fprintf(w, "# HELP vault_argon2_waiting Callers currently queued for an argon2id semaphore slot.\n")
		fmt.Fprintf(w, "# TYPE vault_argon2_waiting gauge\n")
		fmt.Fprintf(w, "vault_argon2_waiting %d\n", gaugeOrZero(c.argon2Waiting))

		fmt.Fprintf(w, "# HELP vault_argon2_wait_nanoseconds_total Cumulative time callers have spent queued for an argon2id semaphore slot.\n")
		fmt.Fprintf(w, "# TYPE vault_argon2_wait_nanoseconds_total counter\n")
		fmt.Fprintf(w, "vault_argon2_wait_nanoseconds_total %d\n", gaugeOrZero(c.argon2WaitNanos))

		fmt.Fprintf(w, "# HELP vault_hibp_shed_total Breach checks skipped because the concurrency cap was full. The check fails open, so each one is a password accepted without being checked.\n")
		fmt.Fprintf(w, "# TYPE vault_hibp_shed_total counter\n")
		fmt.Fprintf(w, "vault_hibp_shed_total %d\n", counterOrZero(c.hibpShed))

		// Auth metrics
		fmt.Fprintf(w, "# HELP vault_login_attempts_total Total login attempts.\n")
		fmt.Fprintf(w, "# TYPE vault_login_attempts_total counter\n")
		fmt.Fprintf(w, "vault_login_attempts_total %d\n", c.loginAttempts.Load())

		fmt.Fprintf(w, "# HELP vault_login_success_total Total successful logins.\n")
		fmt.Fprintf(w, "# TYPE vault_login_success_total counter\n")
		fmt.Fprintf(w, "vault_login_success_total %d\n", c.loginSuccess.Load())

		fmt.Fprintf(w, "# HELP vault_mint_issued_total Tokens signed for a caller-asserted subject via POST /mint.\n")
		fmt.Fprintf(w, "# TYPE vault_mint_issued_total counter\n")
		fmt.Fprintf(w, "vault_mint_issued_total %d\n", c.mintIssued.Load())

		fmt.Fprintf(w, "# HELP vault_mint_rejected_total Mint requests refused by policy.\n")
		fmt.Fprintf(w, "# TYPE vault_mint_rejected_total counter\n")
		fmt.Fprintf(w, "vault_mint_rejected_total %d\n", c.mintRejected.Load())

		fmt.Fprintf(w, "# HELP vault_svcdoc_writes_total Service documents stored.\n")
		fmt.Fprintf(w, "# TYPE vault_svcdoc_writes_total counter\n")
		fmt.Fprintf(w, "vault_svcdoc_writes_total %d\n", c.svcDocWrites.Load())

		fmt.Fprintf(w, "# HELP vault_svcdoc_reads_total Service documents served.\n")
		fmt.Fprintf(w, "# TYPE vault_svcdoc_reads_total counter\n")
		fmt.Fprintf(w, "vault_svcdoc_reads_total %d\n", c.svcDocReads.Load())

		fmt.Fprintf(w, "# HELP vault_svcdoc_rejected_total Service document requests refused on validation, quota or scope.\n")
		fmt.Fprintf(w, "# TYPE vault_svcdoc_rejected_total counter\n")
		fmt.Fprintf(w, "vault_svcdoc_rejected_total %d\n", c.svcDocRejects.Load())

		fmt.Fprintf(w, "# HELP vault_audit_buffer_full_total Audit events that arrived to a full in-memory buffer. Non-critical events were discarded here; critical ones were written straight to the store.\n")
		fmt.Fprintf(w, "# TYPE vault_audit_buffer_full_total counter\n")
		fmt.Fprintf(w, "vault_audit_buffer_full_total %d\n", auditBufferFull.Load())

		fmt.Fprintf(w, "# HELP vault_audit_events_dropped_total Buffered audit entries discarded because a rejected batch would not fit back into the buffer. Each one is a missing audit record.\n")
		fmt.Fprintf(w, "# TYPE vault_audit_events_dropped_total counter\n")
		fmt.Fprintf(w, "vault_audit_events_dropped_total %d\n", auditEventsDropped.Load())

		fmt.Fprintf(w, "# HELP vault_audit_write_failures_total Audit entries the store refused on a synchronous write. Each one is a missing audit record.\n")
		fmt.Fprintf(w, "# TYPE vault_audit_write_failures_total counter\n")
		fmt.Fprintf(w, "vault_audit_write_failures_total %d\n", auditWriteFailures.Load())

		fmt.Fprintf(w, "# HELP vault_background_panics_total Panics recovered in a deferred job or the audit flush loop. The worker survived; the job did not finish.\n")
		fmt.Fprintf(w, "# TYPE vault_background_panics_total counter\n")
		fmt.Fprintf(w, "vault_background_panics_total %d\n", backgroundPanics.Load())

		fmt.Fprintf(w, "# HELP vault_security_alerts_total Security alerts raised from the audit trail by internal/alert. Any non-zero rate is a detection that fired.\n")
		fmt.Fprintf(w, "# TYPE vault_security_alerts_total counter\n")
		fmt.Fprintf(w, "vault_security_alerts_total %d\n", securityAlerts.Load())

		fmt.Fprintf(w, "# HELP vault_unread_forwarding_headers_total Requests that carried a forwarding header while TRUSTED_PROXIES named no proxy. A steady rate means a proxy is in front of vault42 and every client shares one rate-limit bucket.\n")
		fmt.Fprintf(w, "# TYPE vault_unread_forwarding_headers_total counter\n")
		fmt.Fprintf(w, "vault_unread_forwarding_headers_total %d\n", unreadForwarding.Load())

		fmt.Fprintf(w, "# HELP vault_email_override_refused_total Messages whose template override, per-app or from the templates directory, was refused at send; the built-in template was sent instead.\n")
		fmt.Fprintf(w, "# TYPE vault_email_override_refused_total counter\n")
		fmt.Fprintf(w, "vault_email_override_refused_total %d\n", overrideRefused.Load())

		fmt.Fprintf(w, "# HELP vault_login_failed_total Total failed logins.\n")
		fmt.Fprintf(w, "# TYPE vault_login_failed_total counter\n")
		fmt.Fprintf(w, "vault_login_failed_total %d\n", c.loginFailed.Load())

		fmt.Fprintf(w, "# HELP vault_tokens_issued_total Total access tokens issued.\n")
		fmt.Fprintf(w, "# TYPE vault_tokens_issued_total counter\n")
		fmt.Fprintf(w, "vault_tokens_issued_total %d\n", c.tokensIssued.Load())

		fmt.Fprintf(w, "# HELP vault_tokens_refreshed_total Total token refresh operations.\n")
		fmt.Fprintf(w, "# TYPE vault_tokens_refreshed_total counter\n")
		fmt.Fprintf(w, "vault_tokens_refreshed_total %d\n", c.tokensRefreshed.Load())

		fmt.Fprintf(w, "# HELP vault_refresh_token_replays_total Refresh tokens presented after they were already spent. Each one burned a rotation family, and any non-zero rate is a session credential in more than one pair of hands.\n")
		fmt.Fprintf(w, "# TYPE vault_refresh_token_replays_total counter\n")
		fmt.Fprintf(w, "vault_refresh_token_replays_total %d\n", c.refreshReplays.Load())

		fmt.Fprintf(w, "# HELP vault_refresh_family_revoke_failures_total Refresh-token families a refused rotation tried to revoke and the store did not. The request was still refused; each one is a family that stayed live.\n")
		fmt.Fprintf(w, "# TYPE vault_refresh_family_revoke_failures_total counter\n")
		fmt.Fprintf(w, "vault_refresh_family_revoke_failures_total %d\n", c.refreshFamilyRevokeFailures.Load())
	}
}
