package util

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestGetFastIPWithContextReturnsCanceled(t *testing.T) {
	oldLookup := fastIPLookupHostFn
	oldCheck := fastIPCheckLatency
	oldCache := GetFastIPCache()
	oldMeta := GetFastIPMetaCache()
	defer func() {
		fastIPLookupHostFn = oldLookup
		fastIPCheckLatency = oldCheck
		SetFastIPCacheState(oldCache, oldMeta)
	}()

	SetFastIPCacheState("", FastIPMeta{})
	fastIPLookupHostFn = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	started := make(chan struct{})
	fastIPCheckLatency = func(ctx context.Context, domain, ip, port string, results chan<- ResponseInfo) {
		close(started)
		<-ctx.Done()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := GetFastIPWithContext(ctx, "example.com", "443", false)
		done <- err
	}()

	<-started
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("GetFastIPWithContext error = %v, want context.Canceled", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("GetFastIPWithContext did not return promptly after cancel")
	}
}

func TestGetFastIPWithContextIsolatesResolverPolicies(t *testing.T) {
	oldLookup, oldCheck, oldProxy := fastIPLookupHostFn, fastIPCheckLatency, EnvProxyURL
	oldCache, oldMeta, oldKey := GetFastIPCache(), GetFastIPMetaCache(), fastIPCacheKey
	defer func() {
		fastIPLookupHostFn, fastIPCheckLatency, EnvProxyURL = oldLookup, oldCheck, oldProxy
		setFastIPCacheState(oldCache, oldMeta, oldKey)
	}()
	defer SetGeoDNSResolver(CurrentGeoDNSResolver())
	SetGeoDNSResolver("google")
	EnvProxyURL = ""
	SetFastIPCacheState("", FastIPMeta{})

	answers := map[string]string{"google": "192.0.2.1", "": "192.0.2.2", "cloudflare": "192.0.2.3"}
	fastIPLookupHostFn = func(ctx context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(answers[GeoDNSPolicyFromContext(ctx).Resolver()])}, nil
	}
	fastIPCheckLatency = func(_ context.Context, _, ip, _ string, results chan<- ResponseInfo) {
		results <- ResponseInfo{IP: ip}
	}
	for _, resolver := range []string{"google", "", "cloudflare", ""} {
		ctx := WithGeoDNSPolicy(t.Context(), RequestGeoDNSPolicy(resolver))
		got, err := GetFastIPWithContext(ctx, "api.nxtrace.org", "443", false)
		if err != nil || got != answers[resolver] {
			t.Fatalf("resolver %q returned (%q, %v), want %q", resolver, got, err, answers[resolver])
		}
	}
	policy := RequestGeoDNSPolicy("")
	if GetFastIPCacheForEndpoint(policy, "other.example", "443") != "" ||
		GetFastIPCacheForEndpoint(policy, "api.nxtrace.org", "8443") != "" {
		t.Fatal("cached IP was reused for another API endpoint")
	}
}
