package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/nxtrace/NTrace-core/trace"
	"github.com/nxtrace/NTrace-core/util"
)

func TestMCPConcurrentTraceAndMTRKeepRequestPolicies(t *testing.T) {
	defer stubServiceRuntimeForTests(t)()
	svc := New()
	mtr := TraceRequest{Target: "192.0.2.1", DotServer: "cloudflare", PowProvider: "sakura"}
	single := TraceRequest{Target: "192.0.2.2", DotServer: "google"}
	dns, pow := util.CurrentGeoDNSPolicy(), util.PowProviderParam
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	mtrStarted := make(chan struct{})
	traceFinished := make(chan struct{})
	check := func(cfg trace.Config, want TraceRequest) {
		t.Helper()
		desc := cfg.IPGeoDescriptor()
		if !desc.HasGeoDNSResolver || desc.GeoDNSResolver != want.DotServer || desc.PowProvider != want.PowProvider {
			t.Errorf("%s got resolver %q and PoW %q", want.Target, desc.GeoDNSResolver, desc.PowProvider)
		}
		if util.CurrentGeoDNSPolicy() != dns || util.PowProviderParam != pow {
			t.Error("request changed process settings")
		}
	}
	runMTRFn = func(ctx context.Context, _ trace.Method, cfg trace.Config, _ trace.MTROptions, _ trace.MTROnSnapshot) error {
		close(mtrStarted)
		select {
		case <-traceFinished:
			check(cfg, mtr)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	tracerouteWithContextFn = func(_ context.Context, _ trace.Method, cfg trace.Config) (*trace.Result, error) {
		check(cfg, single)
		return &trace.Result{}, nil
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := svc.MTRReport(ctx, MTRReportRequest{TraceRequest: mtr}); err != nil {
			t.Errorf("MTR waiting for concurrent trace: %v", err)
		}
	})
	select {
	case <-mtrStarted:
		if _, err := svc.Traceroute(ctx, single); err != nil {
			t.Errorf("trace: %v", err)
		}
		close(traceFinished)
	case <-ctx.Done():
		t.Error("MTR never started")
	}
	wg.Wait()
}
