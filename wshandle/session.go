package wshandle

import (
	"context"
	"strings"
	"sync"

	"github.com/nxtrace/NTrace-core/util"
)

// The supervisor runs one dial attempt at a time. Reconnects reuse only the
// token issued for this connection, never the CLI's token or another policy's.
type sessionCredentials struct {
	provider string
	token    string
}

type sessionKey struct {
	dns      util.GeoDNSPolicy
	provider string
}

type sessionConn struct {
	conn  *WsConn
	users int
}

var (
	sessionMu sync.Mutex
	sessions  = make(map[sessionKey]*sessionConn)
)

// AcquireSession shares a v3 supervisor across overlapping users of the same
// policy. It belongs to the users collectively, not to the first HTTP request.
func AcquireSession(policy util.GeoDNSPolicy, powProvider string) (*WsConn, func()) {
	key := sessionKey{policy, util.ResolvePowProvider(strings.TrimSpace(powProvider))}
	sessionMu.Lock()
	entry := sessions[key]
	if entry == nil || entry.conn.isClosed() {
		endpoint := apiEndpoint()
		endpoint.credentials = &sessionCredentials{provider: key.provider}
		ctx := util.WithGeoDNSPolicy(context.Background(), policy)
		entry = &sessionConn{conn: newManagedWsConn(ctx, nil, endpoint)}
		sessions[key] = entry
	}
	entry.users++
	sessionMu.Unlock()

	return entry.conn, sync.OnceFunc(func() {
		sessionMu.Lock()
		entry.users--
		closeConn := entry.users == 0
		if closeConn && sessions[key] == entry {
			delete(sessions, key)
		}
		sessionMu.Unlock()
		if closeConn {
			entry.conn.Close()
		}
	})
}

// BeginSession warms the connection before probing. Waiting and teardown never
// hold the pool lock. A canceled waiter cannot stop another user's connection.
func BeginSession(ctx context.Context, policy util.GeoDNSPolicy, powProvider string) func() {
	ctx = normalizeContext(ctx)
	if ctx.Err() != nil {
		return func() {}
	}
	conn, release := AcquireSession(policy, powProvider)
	select {
	case <-conn.firstAttemptDone:
	case <-ctx.Done():
	}
	return release
}
