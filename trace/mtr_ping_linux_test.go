//go:build linux && !android

package trace

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestMTRPingSequenceWrapAndCancellation(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	engine, err := newMTRICMPProber(Config{ICMPUnprivileged: true, SrcAddr: ip.String(), DstIP: ip, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	p := engine.(*mtrPingProber)
	cause := errors.New("reset")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(cause)
	if result, err := p.ProbeTTL(ctx, 1); result.Success || !errors.Is(err, cause) || IsInitializationError(err) {
		t.Fatalf("canceled probe = %+v, %v", result, err)
	}
	if p.seq.Load() != 0 {
		t.Fatal("canceled probe consumed a sequence")
	}
	if err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	got, err := p.ProbeTTL(t.Context(), 1)
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		t.Skipf("ping sockets unavailable: %v", err)
	}
	if err != nil || !got.Success {
		t.Fatalf("first probe after reset: %+v, %v", got, err)
	}
	p.seq.Store(65534)
	var wg sync.WaitGroup
	for ttl := 1; ttl <= 3; ttl++ {
		wg.Go(func() {
			got, err := p.ProbeTTL(t.Context(), ttl)
			if err != nil || !got.Success || got.TTL != ttl || got.Addr == nil || got.Addr.String() != ip.String() || got.Response == nil || got.Response.Kind != MTRResponseDestination {
				t.Errorf("TTL %d: %+v, %v", ttl, got, err)
			}
		})
	}
	wg.Wait()
	if p.seq.Load() != 65537 {
		t.Fatalf("probe counter did not cross wire sequence wrap: %d", p.seq.Load())
	}
}
