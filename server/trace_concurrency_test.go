package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nxtrace/NTrace-core/ipgeo"
	"github.com/nxtrace/NTrace-core/trace"
	"github.com/nxtrace/NTrace-core/util"
)

func TestConcurrentRESTAndWebSocketTracesKeepRequestSettings(t *testing.T) {
	isolateServerNextTraceAPIV4Token(t, "")
	oldProvider, oldBegin := util.EnvDataProvider, beginAPISession
	oldTrace, oldMTR := traceTracerouteFn, traceRunMTRRawFn
	t.Cleanup(func() {
		util.EnvDataProvider, beginAPISession = oldProvider, oldBegin
		traceTracerouteFn, traceRunMTRRawFn = oldTrace, oldMTR
	})
	util.EnvDataProvider = ""
	dns, pow := util.CurrentGeoDNSPolicy(), util.PowProviderParam
	device, mpls := util.SrcDev, util.DisableMPLS

	type requestKey struct{}
	beginAPISession = func(ctx context.Context, policy util.GeoDNSPolicy, provider string) func() {
		want := ctx.Value(requestKey{}).(traceRequest)
		if policy.Resolver() != want.DotServer || provider != want.PowProvider {
			t.Errorf("%s: session got DoT=%q PoW=%q", want.Target, policy.Resolver(), provider)
		}
		return func() {}
	}

	// Hold each probe until all three have entered, including the REST handler.
	entered := make(chan trace.Config, 3)
	release := make(chan struct{})
	var workers sync.WaitGroup
	defer workers.Wait()
	defer close(release)
	traceTracerouteFn = func(_ trace.Method, cfg trace.Config) (*trace.Result, error) {
		entered <- cfg
		<-release
		return &trace.Result{}, nil
	}
	traceRunMTRRawFn = func(_ context.Context, _ trace.Method, cfg trace.Config, _ trace.MTRRawOptions, _ trace.MTRRawOnRecord) error {
		entered <- cfg
		<-release
		return nil
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	rest := traceRequest{Target: "192.0.2.1", DotServer: "google", PowProvider: "rest"}
	ctx := context.WithValue(t.Context(), requestKey{}, rest)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/trace", strings.NewReader(
		`{"target":"192.0.2.1","data_provider":"nexttrace-api","dot_server":"google","pow_provider":"rest","disable_maptrace":true}`))
	c.Request.Header.Set("Content-Type", "application/json")
	workers.Go(func() {
		traceHandler(c)
		if w.Code != http.StatusOK {
			t.Errorf("REST status=%d body=%s", w.Code, w.Body.String())
		}
	})

	for _, req := range []traceRequest{
		{Target: "192.0.2.2", DotServer: "cloudflare", PowProvider: "ws", SourceDevice: "en7", DisableMPLS: true},
		{Target: "192.0.2.3", Mode: "mtr", PowProvider: "mtr", SourceDevice: "en8"},
	} {
		ip := net.ParseIP(req.Target)
		cfg, err := buildTraceConfig(req, trace.ICMPTrace, ip, ipgeo.NextTraceAPIProvider, 0)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Context = context.WithValue(t.Context(), requestKey{}, req)
		setup := &traceExecution{Req: req, IP: ip, Method: trace.ICMPTrace, Config: cfg, NeedsNextTraceAPIV3: true, PowProvider: req.PowProvider}
		workers.Go(func() {
			var err error
			if req.Mode == "mtr" {
				err = executeMTRRaw(cfg.Context, &wsTraceSession{}, setup, trace.MTRRawOptions{HopInterval: time.Second}, nil)
			} else {
				_, _, err = executeTrace(cfg.Context, &wsTraceSession{}, setup, nil)
			}
			if err != nil {
				t.Error(err)
			}
		})
	}

	timeout := time.After(3 * time.Second)
	for i := range 3 {
		select {
		case cfg := <-entered:
			want := cfg.Context.Value(requestKey{}).(traceRequest)
			desc := cfg.IPGeoDescriptor()
			if cfg.DstIP.String() != want.Target || !cfg.IsolateSource || cfg.SourceDevice != want.SourceDevice || cfg.DisableMPLS != want.DisableMPLS ||
				!desc.HasGeoDNSResolver || desc.GeoDNSResolver != want.DotServer || desc.PowProvider != want.PowProvider {
				t.Errorf("%s: got target=%s device=%q disable_mpls=%t descriptor=%+v", want.Target, cfg.DstIP, cfg.SourceDevice, cfg.DisableMPLS, desc)
			}
		case <-timeout:
			t.Fatalf("only %d of 3 traces entered the probe concurrently", i)
		}
	}
	if util.CurrentGeoDNSPolicy() != dns || util.PowProviderParam != pow || util.SrcDev != device || util.DisableMPLS != mpls {
		t.Error("concurrent traces changed global settings")
	}
}
