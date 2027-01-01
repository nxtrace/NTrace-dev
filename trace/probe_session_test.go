package trace

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nxtrace/NTrace-core/trace/internal"
	"github.com/nxtrace/NTrace-core/util"
)

func TestReserveEchoIDCollisionAndRelease(t *testing.T) {
	dst := net.IPv4(127, 0, 0, 1)
	reserve := func() int {
		t.Helper()
		id, err := reserveEchoID(dst, 0xffff)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := reserve(), reserve()
	defer releaseEchoID(dst, second)
	releaseEchoID(dst, first)
	third := reserve()
	defer releaseEchoID(dst, third)
	if first != 0xffff || second == first || second > 0xffff || third != first {
		t.Fatalf("echo IDs before and after release: %d, %d, %d", first, second, third)
	}
}

func TestProbeFlowConflictWaitsAndHonorsCancellation(t *testing.T) {
	oldRandom := util.EnvRandomPort
	util.EnvRandomPort = false
	t.Cleanup(func() { util.EnvRandomPort = oldRandom })
	for _, method := range []Method{TCPTrace, UDPTrace} {
		t.Run(string(method), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := Config{IsolateSource: true, DstIP: net.IPv4(127, 0, 0, 1), SrcAddr: "127.0.0.1", DstPort: 443, SrcPort: 41000}
				reserve := func(cfg Config) func() {
					t.Helper()
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					release, err := cfg.reserveProbeFlow(ctx, method)
					if err != nil || release == nil {
						t.Fatalf("reservation failed for source port %d: %v", cfg.SrcPort, err)
					}
					// MTR passes a copy of the reserved config to each per-TTL traceroute.
					child := cfg
					if unlock, err := child.reserveProbeFlow(ctx, method); err != nil || unlock != nil {
						release()
						t.Fatalf("child tried to reserve its parent's flow: %v", err)
					}
					return release
				}
				release := reserve(base)
				other := base
				other.SrcPort++
				defer reserve(other)()

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				conflict := base
				unlock, err := conflict.reserveProbeFlow(ctx, method)
				release()
				if unlock != nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("conflicting reservation did not wait for cancellation: %v", err)
				}
				reserve(base)()
			})
		})
	}
}

func TestProbeFlowCoordinatesMTUAndUDPPorts(t *testing.T) {
	const basePort = 33434
	ip := net.IPv4(127, 0, 0, 1)
	conn, releaseMTU, err := internal.ListenMTUUDP(t.Context(), ip, ip, 0, basePort)
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	requireMTUWait := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		other, release, err := internal.ListenMTUUDP(ctx, ip, ip, port, basePort)
		if other != nil {
			_ = other.Close()
		}
		if release != nil {
			release()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("conflicting MTU listen returned %v, want deadline exceeded", err)
		}
	}
	requireMTUWait()
	key := probeFlow{UDPTrace, ip.String(), basePort + 1, port}
	unlock, busy := key.tryReserve()
	if unlock != nil {
		unlock()
		t.Error("UDP reserved a destination port inside the active MTU range")
	}
	select {
	case <-busy:
		t.Error("UDP waiter released while MTU was active")
	default:
	}
	_ = conn.Close()
	releaseMTU()
	select {
	case <-busy:
	default:
		t.Fatal("UDP waiter not released after MTU shutdown")
	}

	releaseUDP, busy := key.tryReserve()
	if busy != nil {
		t.Fatal("UDP flow still blocked after MTU shutdown")
	}
	defer releaseUDP()
	requireMTUWait()
}

func TestSessionSourceIgnoresCLICacheAndPortFlag(t *testing.T) {
	oldPort, oldRandom := util.SrcPort, util.EnvRandomPort
	t.Cleanup(func() { util.SrcPort, util.EnvRandomPort = oldPort, oldRandom })
	util.SrcPort, util.EnvRandomPort = 0, false
	cfg := Config{IsolateSource: true, DstIP: net.IPv4(127, 0, 0, 1)}
	for _, src := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 2)} {
		if got, _ := probeLocalIPPort(cfg, src, "icmp"); !got.Equal(src) {
			t.Fatalf("source = %v, want %v", got, src)
		}
	}
	util.SrcPort = -1
	cfg.SrcAddr = "127.0.0.1"
	got, err := PrepareProbeSourceConfig(UDPTrace, cfg)
	if err != nil || got.SrcPort <= 0 || probeRandomPortEnabled(got) {
		t.Fatalf("automatic session port = %d, err = %v", got.SrcPort, err)
	}
	util.SrcPort, cfg.SrcPort = 0, -1
	if !probeRandomPortEnabled(cfg) {
		t.Fatal("request random-port mode ignored")
	}
}

func TestProbeFlowReselectsConflictingPreallocatedPort(t *testing.T) {
	oldRandom := util.EnvRandomPort
	util.EnvRandomPort = false
	t.Cleanup(func() { util.EnvRandomPort = oldRandom })
	cfg, err := PrepareProbeSourceConfig(UDPTrace, Config{
		IsolateSource: true, SrcAddr: "127.0.0.1", DstIP: net.IPv4(127, 0, 0, 1), DstPort: 443, TOS: 184,
	})
	if err != nil || cfg.SrcPort <= 0 {
		t.Fatalf("preallocated source port = %d, err = %v", cfg.SrcPort, err)
	}
	key := probeFlow{UDPTrace, cfg.DstIP.String(), cfg.DstPort, cfg.SrcPort}
	release, busy := key.tryReserve()
	if busy != nil {
		t.Fatal("preallocated port already reserved")
	}
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	unlock, err := cfg.reserveProbeFlow(ctx, UDPTrace)
	if err != nil || unlock == nil {
		t.Fatalf("failed to reselect automatic source port: %v", err)
	}
	defer unlock()
	if cfg.SrcPort <= 0 || cfg.SrcPort == key.srcPort {
		t.Fatalf("selected port = %d, conflicting port = %d", cfg.SrcPort, key.srcPort)
	}
}

func TestProbeFlowDynamicPortSkipsReservedAndBound(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	var bound *net.UDPConn
	for port := 49153; port < 49153+16; port++ {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
		if err == nil {
			bound = conn
			break
		}
	}
	if bound == nil {
		t.Skip("no available UDP loopback port in test range")
	}
	defer func() { _ = bound.Close() }()
	start := bound.LocalAddr().(*net.UDPAddr).Port - 1
	key := probeFlow{UDPTrace, ip.String(), 443, start}
	unlock, busy := key.tryReserve()
	if busy != nil {
		t.Fatal("starting port already reserved")
	}
	defer unlock()
	port, release, err := key.reserveDynamicPort(t.Context(), ip, start)
	if err != nil {
		t.Fatal(err)
	}
	key.srcPort = port
	unexpected, blocked := key.tryReserve()
	release()
	if unexpected != nil {
		unexpected()
		t.Fatal("dynamic port was not reserved")
	}
	if port < start+2 || port > 65535 {
		t.Fatalf("port = %d, want a reservation after %d", port, start+1)
	}
	select {
	case <-blocked:
	default:
		t.Fatalf("port %d still reserved after release", port)
	}
}

func TestRandomPortReservedUntilTracerStops(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	cfg := Config{IsolateSource: true, DstIP: ip, DstPort: 443, SrcPort: -1}
	for _, method := range []Method{TCPTrace, UDPTrace} {
		var ports probePorts
		port, err := ports.sourcePort(t.Context(), cfg, ip, method)
		if err != nil {
			t.Fatal(err)
		}
		key := probeFlow{method, ip.String(), cfg.DstPort, port}
		release, busy := key.tryReserve()
		ports.releaseAll()
		if release != nil {
			release()
			t.Fatalf("%s port %d was unreserved while listening", method, port)
		}
		select {
		case <-busy:
		default:
			t.Fatalf("%s port %d stayed reserved after shutdown", method, port)
		}
	}
}
