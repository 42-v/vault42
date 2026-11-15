package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scriptedRedis answers the startup SCAN and then behaves as told.
type scriptedRedis struct {
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	accepted atomic.Int32
	// hang is how many connections, after the first scan, never answer.
	hang atomic.Int32
}

func newScriptedRedis(t *testing.T) *scriptedRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &scriptedRedis{ln: ln}
	t.Cleanup(func() {
		ln.Close() // #nosec G104 -- test teardown
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			c.Close() // #nosec G104 -- test teardown
		}
	})
	go f.serve()
	return f
}

func (f *scriptedRedis) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.accepted.Add(1)
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		go f.handle(c)
	}
}

func (f *scriptedRedis) handle(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "*") {
			continue
		}
		var n int
		fmt.Sscanf(line[1:], "%d", &n) // #nosec G104 -- test helper
		args := make([]string, 0, n)
		for range n {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			v, err := r.ReadString('\n')
			if err != nil {
				return
			}
			args = append(args, strings.TrimRight(v, "\r\n"))
		}
		if len(args) > 0 && args[0] == "SCAN" {
			c.Write([]byte("*2\r\n$1\r\n0\r\n*0\r\n")) // #nosec G104 -- test helper
			continue
		}
		if f.hang.Load() > 0 {
			f.hang.Add(-1)
			continue
		}
		c.Write([]byte("+OK\r\n")) // #nosec G104 -- test helper
	}
}

// IsFlagged is read on every request. Flag held fs.mu across a Redis call with no
// deadline, so a Redis that stopped answering froze the whole bridge, for every
// client, on one decoy hit.
func TestAHungRedisDoesNotStopTheBridge(t *testing.T) {
	f := newScriptedRedis(t)
	f.hang.Store(1000)
	fs := NewFlagStore(time.Hour, f.ln.Addr().String())
	if fs.redis == nil {
		t.Fatal("redis not connected")
	}
	defer fs.Close()
	fs.redis.timeout = 300 * time.Millisecond

	flagged := make(chan struct{})
	go func() {
		fs.Flag("203.0.113.1", "decoy:/wp-admin", 100)
		close(flagged)
	}()
	time.Sleep(50 * time.Millisecond)

	read := make(chan struct{})
	go func() {
		fs.IsFlagged("198.51.100.9")
		close(read)
	}()
	select {
	case <-read:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("IsFlagged blocked behind a Redis write, so every request stalls with it")
	}

	select {
	case <-flagged:
	case <-time.After(3 * time.Second):
		t.Fatal("Flag did not return past the deadline, so a request hangs for as long as Redis does")
	}
	if !fs.IsFlagged("203.0.113.1") {
		t.Error("the flag was lost with the Redis write; memory is what routes the request")
	}
}

// A reply that timed out can still arrive, and would then answer the next command.
// The connection has to be replaced, not reused.
func TestARedisTimeoutReplacesTheConnection(t *testing.T) {
	f := newScriptedRedis(t)
	fs := NewFlagStore(time.Hour, f.ln.Addr().String())
	if fs.redis == nil {
		t.Fatal("redis not connected")
	}
	defer fs.Close()
	fs.redis.timeout = 200 * time.Millisecond

	f.hang.Store(1)
	if err := fs.redis.Set("k", "v", time.Minute); err == nil {
		t.Fatal("a Redis that never replied reported success")
	}
	before := f.accepted.Load()
	if err := fs.redis.Set("k", "v", time.Minute); err != nil {
		t.Fatalf("the next command failed instead of redialling: %v", err)
	}
	if f.accepted.Load() != before+1 {
		t.Errorf("connections went from %d to %d, want a redial", before, f.accepted.Load())
	}
}

// An error reply leaves the stream in step, so it must not cost a reconnect.
func TestARedisErrorReplyKeepsTheConnection(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	rc := &redisClient{conn: client, r: bufio.NewReader(client), timeout: time.Second}
	defer rc.Close()
	go func() {
		buf := make([]byte, 256)
		server.Read(buf)                      // #nosec G104 -- test helper
		server.Write([]byte("-ERR nope\r\n")) // #nosec G104 -- test helper
	}()
	if _, err := rc.do("GET", "k"); err == nil {
		t.Fatal("an error reply reported success")
	}
	if rc.conn == nil {
		t.Error("an error reply dropped a connection that was still in step")
	}
}

// A blank line from the server indexed line[0] and panicked inside a request.
func TestABlankRedisReplyIsAnErrorRatherThanAPanic(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	rc := &redisClient{conn: client, r: bufio.NewReader(client), timeout: time.Second}
	defer rc.Close()
	go func() {
		buf := make([]byte, 256)
		server.Read(buf)             // #nosec G104 -- test helper
		server.Write([]byte("\r\n")) // #nosec G104 -- test helper
	}()
	if _, err := rc.do("GET", "k"); err == nil {
		t.Error("a blank reply reported success")
	}
}

// One decoy hit per address costs an attacker nothing and a /64 holds plenty. The
// three other per-source tables here refuse at maxTrackedIPs; this one had no cap,
// and 100k entries was 38 MiB against a 64 MiB limit.
func TestFlagStoreIsBoundedAndKeepsWhatItHolds(t *testing.T) {
	fs := NewFlagStore(time.Hour, "")
	defer fs.Close()
	for i := range maxTrackedIPs {
		if !fs.Flag(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "decoy:/x", 100) {
			t.Fatalf("entry %d was refused below the cap", i)
		}
	}
	if fs.Flag("2001:db8::1", "decoy:/x", 100) {
		t.Error("a new address was stored past the cap")
	}
	if fs.IsFlagged("2001:db8::1") {
		t.Error("a refused flag took effect")
	}
	if len(fs.flags) != maxTrackedIPs {
		t.Errorf("entries = %d, want %d", len(fs.flags), maxTrackedIPs)
	}
	// Renewing someone already held costs no room, and must still work at the cap.
	if !fs.Flag("10.0.0.1", "decoy:/y", 100) {
		t.Error("refreshing a held address was refused at the cap")
	}
}

// At the cap the table may be full of the dead. Reaping on a tick means a flood could
// hold real flags out until then, so a refusal looks for room first.
func TestFlagStoreMakesRoomFromExpiredEntries(t *testing.T) {
	fs := NewFlagStore(time.Hour, "")
	defer fs.Close()
	past := time.Now().Add(-time.Minute)
	for i := range maxTrackedIPs {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		fs.flags[ip] = &FlagEntry{IP: ip, ExpiresAt: past}
	}
	if !fs.Flag("2001:db8::2", "decoy:/x", 100) {
		t.Error("a table holding only expired entries refused a new flag")
	}
	if !fs.IsFlagged("2001:db8::2") {
		t.Error("the flag did not take effect")
	}
}
