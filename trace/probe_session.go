package trace

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"

	"github.com/nxtrace/NTrace-core/trace/internal"
	"github.com/nxtrace/NTrace-core/util"
)

func prepareSessionSource(method Method, cfg Config) (Config, error) {
	src := net.ParseIP(cfg.SrcAddr)
	if cfg.SrcAddr != "" && (src == nil || (src.To4() == nil) != (cfg.DstIP.To4() == nil)) {
		return cfg, wrapProbeSetupError(fmt.Errorf("invalid source address %q for %s", cfg.SrcAddr, cfg.DstIP))
	}
	autoPort := method != ICMPTrace && cfg.SrcPort == 0 && !probeRandomPortEnabled(cfg)
	if src != nil && !autoPort {
		return cfg, nil
	}
	proto := probeProtocol(method, cfg.DstIP)
	ip, port := util.SessionIPPort(cfg.DstIP, src, proto)
	if ip == nil {
		return cfg, wrapProbeSetupError(fmt.Errorf("cannot determine local source for %s", cfg.DstIP))
	}
	cfg.SrcAddr = ip.String()
	if autoPort {
		cfg.SrcPort = port
		cfg.autoSrcPort = true
	}
	return cfg, nil
}

// Raw sockets can see replies for other sessions. Match the fields available
// to the decoders: target and echo ID, or target, protocol and both ports.
type probeFlow struct {
	method           Method
	target           string
	dstPort, srcPort int
}

var activeTCPFlows sync.Map // TCP probeFlow -> chan struct{} closed on release

func (key probeFlow) tryReserve() (release func(), busy <-chan struct{}) {
	if key.method == UDPTrace {
		return internal.TryReserveUDPFlow(key.target, key.dstPort, key.srcPort)
	}
	done := make(chan struct{})
	if prev, loaded := activeTCPFlows.LoadOrStore(key, done); loaded {
		return nil, prev.(chan struct{})
	}
	return func() {
		activeTCPFlows.Delete(key)
		close(done)
	}, nil
}

func (cfg *Config) reserveProbeFlow(ctx context.Context, method Method) (func(), error) {
	if !cfg.IsolateSource || cfg.flowReserved || method == ICMPTrace {
		return nil, nil
	}
	if cfg.SrcPort < -1 || cfg.SrcPort > 65535 || cfg.DstPort < 1 || cfg.DstPort > 65535 {
		return nil, wrapProbeSetupError(fmt.Errorf("invalid probe ports %d -> %d", cfg.SrcPort, cfg.DstPort))
	}
	if probeRandomPortEnabled(*cfg) {
		return nil, nil
	}
	prepared, err := PrepareProbeSourceConfig(method, *cfg)
	if err != nil {
		return nil, err
	}
	*cfg = prepared
	key := probeFlow{method, cfg.DstIP.String(), cfg.DstPort, cfg.SrcPort}
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		release, busy := key.tryReserve()
		if busy == nil {
			// MTR's per-TTL traceroutes share the outer session's reservation.
			cfg.flowReserved = true
			return release, nil
		}
		if cfg.autoSrcPort {
			port, release, err := reserveEphemeralPort(ctx, *cfg, net.ParseIP(cfg.SrcAddr), method)
			if err != nil {
				return nil, err
			}
			cfg.SrcPort, cfg.flowReserved = port, true
			return release, nil
		}
		select {
		case <-busy:
		case <-ctxDoneChan(ctx):
			return nil, ctx.Err()
		}
	}
}

// Each tracer releases its random ports after all senders and listeners join.
// Cancellation alone can race a final write on the old socket.
type probePorts struct {
	mu       sync.Mutex
	releases []func()
}

func (p *probePorts) releaseAll() {
	for _, release := range p.releases {
		release()
	}
	p.releases = nil
}

func (p *probePorts) sourcePort(ctx context.Context, cfg Config, src net.IP, method Method) (int, error) {
	if !probeRandomPortEnabled(cfg) && cfg.SrcPort > 0 {
		return cfg.SrcPort, nil
	}
	if cfg.IsolateSource {
		port, release, err := reserveEphemeralPort(ctx, cfg, src, method)
		if err != nil {
			return 0, err
		}
		p.mu.Lock()
		p.releases = append(p.releases, release)
		p.mu.Unlock()
		return port, nil
	}
	_, port := probeLocalIPPort(cfg, src, probeProtocol(method, cfg.DstIP))
	return port, nil
}

func probeProtocol(method Method, dst net.IP) string {
	if dst.To4() == nil {
		return string(method) + "6"
	}
	return string(method)
}

func reserveEphemeralPort(ctx context.Context, cfg Config, src net.IP, method Method) (int, func(), error) {
	// A raw probe does not retain a kernel port binding. Retry if the OS
	// suggested a port still being matched by another active trace.
	key := probeFlow{method: method, target: cfg.DstIP.String(), dstPort: cfg.DstPort}
	for range 8 {
		_, port := probeLocalIPPort(cfg, src, probeProtocol(method, cfg.DstIP))
		if port <= 0 {
			return 0, nil, wrapProbeSetupError(fmt.Errorf("cannot allocate a source port for %s", cfg.DstIP))
		}
		key.srcPort = port
		if release, busy := key.tryReserve(); busy == nil {
			return port, release, nil
		}
	}
	return key.reserveDynamicPort(ctx, src, dynamicPortMin+rand.IntN(dynamicPortCount))
}

const (
	dynamicPortMin   = 49152
	dynamicPortCount = 65536 - dynamicPortMin
)

// After repeated kernel collisions, check the IANA dynamic range once from
// a random offset. A port must be free both in this process and on the host.
func (key probeFlow) reserveDynamicPort(ctx context.Context, src net.IP, start int) (int, func(), error) {
	proto := probeProtocol(key.method, src)
	for i := range dynamicPortCount {
		if ctx != nil && ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		key.srcPort = dynamicPortMin + (start-dynamicPortMin+i)%dynamicPortCount
		release, busy := key.tryReserve()
		if busy != nil {
			continue
		}
		if _, port := bindProbePort(src, proto, key.srcPort); port > 0 {
			return port, release, nil
		}
		release()
	}
	return 0, nil, wrapProbeSetupError(fmt.Errorf("no available dynamic source port for %s", key.target))
}

type echoKey struct {
	target string
	id     int
}

var activeEchoIDs sync.Map

func reserveEchoID(dst net.IP, candidate int) (int, error) {
	key := echoKey{target: dst.String()}
	for range 1 << 16 {
		key.id = candidate
		if _, busy := activeEchoIDs.LoadOrStore(key, struct{}{}); !busy {
			return candidate, nil
		}
		candidate = (candidate + 1) & 0xffff
	}
	return 0, wrapProbeSetupError(fmt.Errorf("no available ICMP echo ID for %s", dst))
}

func releaseEchoID(dst net.IP, id int) {
	activeEchoIDs.Delete(echoKey{dst.String(), id})
}
