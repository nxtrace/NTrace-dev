package trace

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/nxtrace/NTrace-core/trace/internal"
)

func validatePingBackend(method Method, cfg Config) error {
	if !cfg.ICMPUnprivileged {
		return nil
	}
	switch {
	case method != ICMPTrace:
		return wrapProbeSetupError(fmt.Errorf("--icmp-unprivileged requires ICMP, got %s", method))
	case runtime.GOOS != "linux":
		return wrapProbeSetupError(fmt.Errorf("--icmp-unprivileged requires Linux"))
	case cfg.FWMarkSet:
		return wrapProbeSetupError(fmt.Errorf("--icmp-unprivileged cannot be combined with --fwmark"))
	}
	return nil
}

// Both schedulers own the probe lifetime and concurrency limit. The socket
// only belongs to this attempt, so the result needs no shared reply table.
func (cfg Config) ping(ctx context.Context, spec *internal.ICMPSpec, ttl int, seq uint16) (internal.ReceivedMessage, time.Duration, error) {
	size := resolveProbePayloadSize(ICMPTrace, cfg.DstIP, cfg.PktSize, cfg.RandomPacketSize)
	msg, rtt, err := spec.Ping(ctx, seq, ttl, cfg.TOS, size, cfg.Timeout)
	if ctx.Err() != nil {
		return internal.ReceivedMessage{}, 0, context.Cause(ctx)
	}
	return msg, rtt, err
}

func (r *Result) tracePing(ctx context.Context, spec *internal.ICMPSpec, cfg Config, final *atomic.Int32, ttl, attempt int, seq uint16) error {
	msg, rtt, err := cfg.ping(ctx, spec, ttl, seq)
	// The trace coordinator owns the completion cause (including natural
	// completion). A canceled attempt must not log it as a send failure.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if msg.Peer == nil {
		r.addTimeout(Hop{TTL: ttl, Error: errHopLimitTimeout}, final, attempt, cfg.NumMeasurements, cfg.MaxAttempts)
		return nil
	}
	hop := Hop{TTL: ttl, Success: true, Address: msg.Peer, RTT: rtt}
	r.addMatchedHop(hop, probeResponseFromICMP(msg.ICMP), final, attempt, cfg.NumMeasurements, cfg.MaxAttempts, cfg)
	return nil
}

type mtrPingProber struct {
	spec *internal.ICMPSpec
	cfg  Config
	seq  atomic.Uint32
}

func newMTRICMPProber(cfg Config) (mtrTTLProber, error) {
	if !cfg.ICMPUnprivileged {
		return newMTRICMPEngine(cfg)
	}
	src, err := resolveProbeSource(ICMPTrace, &cfg, net.ParseIP(cfg.SrcAddr))
	if err != nil {
		return nil, wrapProbeSetupError(err)
	}
	if src == nil {
		return nil, wrapProbeSetupError(fmt.Errorf("cannot determine local IP for MTR ICMP"))
	}
	version := 4
	if cfg.DstIP.To4() == nil {
		version = 6
	}
	spec := internal.NewICMPSpec(version, 0, 0, src, cfg.DstIP)
	applyICMPSourceDevice(spec, cfg.OSType, cfg.SourceDevice)
	spec.FWMarkSet = cfg.FWMarkSet
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	return &mtrPingProber{spec: spec, cfg: cfg}, nil
}

func (p *mtrPingProber) ProbeTTL(ctx context.Context, ttl int) (mtrProbeResult, error) {
	result := mtrProbeResult{TTL: ttl}
	if ctx.Err() != nil {
		return result, context.Cause(ctx)
	}
	// Concurrent probes with the same wire sequence have distinct kernel IDs.
	msg, rtt, err := p.cfg.ping(ctx, p.spec, ttl, uint16(p.seq.Add(1)))
	if err != nil || msg.Peer == nil {
		return result, err
	}
	result.Success, result.Addr, result.RTT = true, msg.Peer, rtt
	result.Response = mtrProbeResponseFromProbe(probeResponseFromICMP(msg.ICMP))
	return result, nil
}

// The scheduler cancels the generation context before Reset and the session
// context before Close. No socket or reply state survives ProbeTTL.
func (*mtrPingProber) Reset() error { return nil }
func (*mtrPingProber) Close() error { return nil }
