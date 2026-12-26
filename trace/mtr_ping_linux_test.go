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

	"github.com/nxtrace/NTrace-core/internal/routeprobe"
)

func TestPingZeroTOSUsesSessionSource(t *testing.T) {
	stubProbeRoute(t, func(context.Context, routeprobe.Request) (routeprobe.Route, error) {
		return routeprobe.Route{}, errors.New("unexpected Netlink route query")
	})
	cfg := Config{ICMPUnprivileged: true, DstIP: net.IPv4(127, 0, 0, 1), SrcAddr: "127.0.0.2", SourceDevice: "lo"}
	engine, err := newMTRICMPProber(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	spec := engine.(*mtrPingProber).spec
	if spec.SrcIP.String() != cfg.SrcAddr || spec.SourceDevice != cfg.SourceDevice {
		t.Fatalf("lost explicit source: %s, %s", spec.SrcIP, spec.SourceDevice)
	}
	cfg.SrcAddr, cfg.SourceDevice = "", ""
	got, err := NormalizeExplicitSourceConfig(ICMPTrace, cfg)
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		t.Skipf("ping sockets unavailable: %v", err)
	}
	if err != nil || got.SrcAddr != "127.0.0.1" {
		t.Fatalf("ICMP route source = %s, err=%v", got.SrcAddr, err)
	}
}

func TestPingAutoSourceForwardsDeviceAndTOS(t *testing.T) {
	cfg := Config{ICMPUnprivileged: true, DstIP: net.IPv4(127, 0, 0, 1), SourceDevice: "lo", TOS: 184}
	previous := queryPingSource
	t.Cleanup(func() { queryPingSource = previous })
	queryPingSource = func(dst net.IP, device string, tos int) (string, error) {
		if !dst.Equal(cfg.DstIP) || device != cfg.SourceDevice || tos != cfg.TOS {
			t.Fatalf("ping route arguments: dst=%s device=%q tos=%d", dst, device, tos)
		}
		return "127.0.0.2", nil
	}
	got, err := NormalizeExplicitSourceConfig(ICMPTrace, cfg)
	if err != nil || got.SrcAddr != "127.0.0.2" {
		t.Fatalf("automatic ping source = %q, err=%v", got.SrcAddr, err)
	}
}

func TestMTRPingSequenceWrapAndCancellation(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	engine, err := newMTRICMPProber(Config{ICMPUnprivileged: true, SrcAddr: ip.String(), DstIP: ip, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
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

func TestMTRPingSendErrorIsNotInitialization(t *testing.T) {
	engine, err := newMTRICMPProber(Config{ICMPUnprivileged: true, SrcAddr: "127.0.0.1", DstIP: net.IPv4(127, 0, 0, 1), PktSize: 65536})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	_, err = engine.ProbeTTL(t.Context(), 1)
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		t.Skipf("ping sockets unavailable: %v", err)
	}
	if !errors.Is(err, syscall.EMSGSIZE) || IsInitializationError(err) {
		t.Fatalf("oversized ping lost its send error or aborted the session: %v", err)
	}
}
