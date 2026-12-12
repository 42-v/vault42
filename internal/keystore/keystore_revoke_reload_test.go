package keystore

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
)

// revokeThenFailPool is a backend that commits the revoke UPDATE and refuses every
// other statement, which is the state of a database that went away between the two.
func revokeThenFailPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRevokeThenFail(conn)
		}
	}()
	pool, err := pgxpool.New(context.Background(), "postgres://scripted:scripted@"+ln.Addr().String()+
		"/scripted?sslmode=disable&default_query_exec_mode=simple_protocol")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("connect to the scripted backend: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_ = ln.Close()
	})
	return pool
}

func serveRevokeThenFail(conn net.Conn) {
	defer conn.Close()
	be := pgproto3.NewBackend(conn, conn)
	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for _, p := range [][2]string{
		{"server_version", "16.0"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"TimeZone", "UTC"},
		{"standard_conforming_strings", "on"},
		{"integer_datetimes", "on"},
	} {
		be.Send(&pgproto3.ParameterStatus{Name: p[0], Value: p[1]})
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := be.Flush(); err != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Query:
			if strings.Contains(m.String, "UPDATE auth.signing_keys SET status = 'revoked'") {
				be.Send(&pgproto3.CommandComplete{CommandTag: []byte("UPDATE 1")})
			} else {
				be.Send(&pgproto3.ErrorResponse{
					Severity: "ERROR", Code: "57P01",
					Message: "terminating connection due to administrator command",
				})
			}
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if err := be.Flush(); err != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		}
	}
}

// The revoke has committed by the time the reload runs. Reporting the reload's failure
// would tell the operator a withdrawn key is still live and keep the revocation out of
// the audit log, so Revoke succeeds and the failed reload is logged for the next tick.
func TestKeyStore_RevokeThatCommittedSucceedsWhenTheReloadFails(t *testing.T) {
	var logBuf keystoreLogBuffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prev)

	ks, err := New(revokeThenFailPool(t), make([]byte, 32), time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ks.Revoke(context.Background(), "kid-1"); err != nil {
		if errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("the scripted revoke matched no row, so this proves nothing: %v", err)
		}
		t.Fatalf("Revoke reported failure after the revocation committed: %v", err)
	}
	if !strings.Contains(logBuf.String(), "revoked key kid-1, but the reload failed") {
		t.Errorf("the failed reload left no log line; the pod's drift is invisible: %q", logBuf.String())
	}
}
