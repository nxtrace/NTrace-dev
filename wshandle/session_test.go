package wshandle

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"

	"github.com/nxtrace/NTrace-core/util"
)

func TestAcquireSessionIsolatesPoliciesAcrossReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer := newSupervisorTestDialer()
		defer installSupervisorTestDialer(dialer)()
		oldFastIP, oldToken := wsGetFastIPFn, wsGetTokenFn
		oldHost, oldProvider, oldCache := util.EnvHostPort, util.EnvPowProvider, loadCachedToken()
		defer func() {
			wsGetFastIPFn, wsGetTokenFn = oldFastIP, oldToken
			util.EnvHostPort, util.EnvPowProvider = oldHost, oldProvider
			storeCachedToken(oldCache)
		}()
		envToken, util.EnvHostPort, util.EnvPowProvider = "", "api.example.test", ""
		storeCachedToken("cli")
		wsGetFastIPFn = func(ctx context.Context, _, _ string, _ bool) (string, error) {
			if util.GeoDNSPolicyFromContext(ctx).Resolver() == "google" {
				return "192.0.2.1", nil
			}
			return "192.0.2.2", nil
		}
		wsGetTokenFn = func(ctx context.Context, host, _, _ string) (string, error) {
			return util.GeoDNSPolicyFromContext(ctx).Resolver() + "-" + host, nil
		}
		checkDial := func(wantToken string) {
			t.Helper()
			synctest.Wait()
			select {
			case req := <-dialer.calls:
				if req.Header.Get("Authorization") != "Bearer "+wantToken {
					t.Fatal("dial used credentials from another policy")
				}
			default:
				t.Fatal("missing session dial")
			}
		}

		google := util.NewGeoDNSPolicy("google", true)
		firstWire := newSupervisorTestWire()
		dialer.results <- supervisorTestDialResult{wire: firstWire}
		first, releaseFirst := AcquireSession(google, "sakura")
		shared, releaseShared := AcquireSession(google, " sakura ")
		defer releaseShared()
		releaseFirst()
		if first != shared || shared.isClosed() {
			t.Fatal("releasing one user disrupted the shared session")
		}
		sakura := util.ResolvePowProvider("sakura")
		checkDial("google-" + sakura)

		dialer.results <- supervisorTestDialResult{wire: newSupervisorTestWire()}
		_, releaseDNS := AcquireSession(util.NewGeoDNSPolicy("cloudflare", true), "sakura")
		defer releaseDNS()
		checkDial("cloudflare-" + sakura)

		dialer.results <- supervisorTestDialResult{wire: newSupervisorTestWire()}
		_, releasePoW := AcquireSession(google, "")
		defer releasePoW()
		checkDial("google-192.0.2.1")

		dialer.results <- supervisorTestDialResult{wire: newSupervisorTestWire()}
		firstWire.reads <- supervisorTestRead{err: errors.New("disconnect")}
		synctest.Wait()
		time.Sleep(wsClientReconnectDelay)
		checkDial("google-" + sakura)
		if !shared.IsConnected() || loadCachedToken() != "cli" {
			t.Fatal("reconnect failed or changed CLI credentials")
		}
	})
}

func TestAcquireSessionStopsDefaultRetriesAfterLastRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer := newSupervisorTestDialer()
		defer installSupervisorTestDialer(dialer)()
		oldHost := util.EnvHostPort
		defer func() { util.EnvHostPort = oldHost }()
		util.EnvHostPort = "192.0.2.1:443"
		dialer.results <- supervisorTestDialResult{err: errors.New("dial failed")}

		conn, release := AcquireSession(util.RequestGeoDNSPolicy(""), "")
		defer conn.Close()
		synctest.Wait()
		if calls := supervisorDialCallCount(dialer); calls != 1 || conn.IsConnecting() || conn.IsConnected() {
			t.Fatalf("expected one failed dial in retry wait, got %d calls", calls)
		}
		release()
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls := supervisorDialCallCount(dialer); calls != 0 {
			t.Errorf("dial retries after last release = %d, want 0", calls)
		}
		sessionMu.Lock()
		defer sessionMu.Unlock()
		if len(sessions) != 0 {
			t.Errorf("sessions after last release = %d, want 0", len(sessions))
		}
	})
}

func TestAcquireSessionCancelPreservesPeerRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer := newSupervisorTestDialer()
		defer installSupervisorTestDialer(dialer)()
		oldHost := util.EnvHostPort
		defer func() { util.EnvHostPort = oldHost }()
		util.EnvHostPort = "192.0.2.1:443"
		wire := newSupervisorTestWire()
		dialer.results <- supervisorTestDialResult{wire: wire}

		policy := util.RequestGeoDNSPolicy("google")
		conn, release := AcquireSession(policy, "")
		defer release()
		peer, releasePeer := AcquireSession(policy, "")
		defer releasePeer()
		synctest.Wait()
		if conn != peer {
			t.Fatal("same policy should share a connection")
		}
		send := func(ctx context.Context, client *WsConn, ip string) <-chan supervisorTestRequestResult {
			t.Helper()
			done := make(chan supervisorTestRequestResult, 1)
			go func() {
				response, err := client.RequestMessage(ctx, ip)
				done <- supervisorTestRequestResult{response: response, err: err}
			}()
			synctest.Wait()
			requireSupervisorWrite(t, wire, websocket.TextMessage, ip)
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := send(ctx, conn, "203.0.113.42")
		second := send(t.Context(), peer, "203.0.113.43")
		cancel()
		synctest.Wait()
		if got := <-first; !errors.Is(got.err, context.Canceled) {
			t.Fatalf("canceled request = %+v", got)
		}
		const response = `{"ip":"203.0.113.43","asnumber":"TEST"}`
		wire.reads <- supervisorTestRead{data: response}
		synctest.Wait()
		select {
		case got := <-second:
			if got.err != nil || got.response != response {
				t.Fatalf("peer request = %+v, want %s", got, response)
			}
		default:
			t.Fatal("peer did not receive its response")
		}
	})
}
