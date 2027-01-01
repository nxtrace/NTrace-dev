package trace

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/layers"
	"golang.org/x/sync/semaphore"

	"github.com/nxtrace/NTrace-core/trace/internal"
	"github.com/nxtrace/NTrace-core/util"
)

type UDPTracerIPv6 struct {
	Config
	ports     probePorts
	wg        sync.WaitGroup
	res       Result
	pending   map[int]struct{}
	pendingMu sync.Mutex
	sentAt    map[int]sentInfo
	sentMu    sync.RWMutex
	SrcIP     net.IP
	final     atomic.Int32
	sem       *semaphore.Weighted
	matchQ    chan matchTask
	readyICMP chan struct{}
}

func (t *UDPTracerIPv6) waitAllReady(ctx context.Context) error {
	return waitProbeListeners(ctx, t.readyICMP)
}

func (t *UDPTracerIPv6) ttlComp(ttl int) bool {
	return t.res.ttlDisplayComplete(ttl, t.NumMeasurements)
}

func (t *UDPTracerIPv6) PrintFunc(ctx context.Context, cancel context.CancelCauseFunc) {
	defer t.wg.Done()

	ttl := t.BeginHop - 1
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		nextTTL, stop := advanceStableTracePrint(
			ctx, &t.res, ttl, t.MaxHops, t.NumMeasurements, &t.final,
			t.AsyncPrinter, t.RealtimePrinter,
		)
		ttl = nextTTL
		if stop {
			cancel(errNaturalDone)
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (t *UDPTracerIPv6) launchTTL(ctx context.Context, cancel context.CancelCauseFunc, s *internal.UDPSpec, ttl int) {
	t.wg.Add(1)
	go func(ttl int) {
		defer t.wg.Done()
		defer t.res.markTTLLaunchDoneAndCommit(ctx, ttl, t.NumMeasurements, &t.final)
		for i := 0; i < t.MaxAttempts; i++ {
			// 若此 TTL 已完成或 ctx 已取消，则不再发起新的尝试
			if t.ttlComp(ttl) || ctx.Err() != nil {
				return
			}

			if !t.res.markAttemptLaunched(ttl, i, &t.final) {
				return
			}
			t.wg.Add(1)
			go func(ttl, i int) {
				defer t.wg.Done()
				err := t.send(ctx, s, ttl, i)
				if IsInitializationError(err) {
					cancel(err)
					t.res.settleAttempt(ttl, i)
					return
				}
				if err != nil && !errors.Is(err, context.Canceled) {
					if util.EnvDevMode {
						panic(err)
					}
					fmt.Fprintf(os.Stderr, "send error (ttl=%d, attempt=%d): %v\n", ttl, i, err)
				}
				if err != nil {
					if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
						t.res.addFailedAttempt(Hop{TTL: ttl, Error: err}, &t.final, i, t.NumMeasurements, t.MaxAttempts)
					} else {
						t.res.settleAttempt(ttl, i)
					}
				}
			}(ttl, i)

			if i+1 == t.MaxAttempts {
				return
			}
			if !waitForTraceDelay(ctx, time.Millisecond*time.Duration(t.PacketInterval)) {
				return
			}
		}
	}(ttl)
}

func (t *UDPTracerIPv6) markPending(seq int) {
	t.pendingMu.Lock()
	defer t.pendingMu.Unlock()
	t.pending[seq] = struct{}{}
}

func (t *UDPTracerIPv6) clearPending(seq int) bool {
	t.pendingMu.Lock()
	defer t.pendingMu.Unlock()
	_, ok := t.pending[seq]
	delete(t.pending, seq)
	return ok
}

func (t *UDPTracerIPv6) storeSent(seq, srcPort int, start time.Time) {
	t.sentMu.Lock()
	defer t.sentMu.Unlock()
	t.sentAt[seq] = sentInfo{srcPort: srcPort, start: start}
}

func (t *UDPTracerIPv6) lookupSent(seq int) (srcPort int, start time.Time, ok bool) {
	t.sentMu.RLock()
	defer t.sentMu.RUnlock()
	si, ok := t.sentAt[seq]
	if !ok {
		return 0, time.Time{}, false
	}
	return si.srcPort, si.start, true
}

func (t *UDPTracerIPv6) dropSent(seq int) {
	t.sentMu.Lock()
	defer t.sentMu.Unlock()
	delete(t.sentAt, seq)
}

func (t *UDPTracerIPv6) addHopWithIndex(peer net.Addr, ttl, i int, rtt time.Duration, mpls []string, response probeResponse) {
	if f := t.final.Load(); f != -1 && ttl > int(f) {
		t.res.settleAttempt(ttl, i)
		return
	}
	h := Hop{
		Success: true,
		Address: peer,
		TTL:     ttl,
		RTT:     rtt,
		MPLS:    mpls,
	}
	t.res.addMatchedHop(h, response, &t.final, i, t.NumMeasurements, t.MaxAttempts, t.Config)
}

func (t *UDPTracerIPv6) matchWorker(ctx context.Context) {
	defer t.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-t.matchQ:
			if !ok {
				return
			}

			var (
				srcPort int
				start   time.Time
			)
			if !retryTraceProbeLookup(ctx, func() bool {
				var found bool
				srcPort, start, found = t.lookupSent(task.seq)
				return found
			}) {
				continue
			}

			if task.srcPort != srcPort {
				continue
			}

			// 将 task.seq 转为 16 位无符号数
			u := uint16(task.seq)

			// 高 8 位是 TTL
			ttl := int((u >> 8) & 0xFF)

			// 低 8 位是索引 i
			i := int(u & 0xFF)

			if t.clearPending(task.seq) {
				rtt := task.finish.Sub(start)
				t.addHopWithIndex(task.peer, ttl, i, rtt, task.mpls, task.response)
			}
			t.dropSent(task.seq)
		}
	}
}

func (t *UDPTracerIPv6) Execute() (res *Result, err error) {
	defer t.ports.releaseAll()
	// 初始化 pending、sentAt 和 matchQ
	t.pending = make(map[int]struct{})
	t.sentAt = make(map[int]sentInfo)
	t.matchQ = make(chan matchTask, 60)

	// 创建就绪通道
	t.readyICMP = make(chan struct{})

	if len(t.res.Hops) > 0 {
		return &t.res, errTracerouteExecuted
	}

	// 初始化 res.Hops 和 res.tailDone，并预分配到 MaxHops
	t.res.Hops = make([][]Hop, t.MaxHops)
	t.res.tailDone = make([]bool, t.MaxHops)
	t.res.setGeoWait(t.NumMeasurements)

	// 解析并校验用户指定的 IPv6 源地址
	SrcAddr := net.ParseIP(t.SrcAddr)
	if t.SrcAddr != "" && !util.IsIPv6(SrcAddr) {
		return nil, errors.New("invalid IPv6 SrcAddr: " + t.SrcAddr)
	}
	var sourceErr error
	t.SrcIP, sourceErr = resolveProbeSource(UDPTrace, &t.Config, SrcAddr)
	if sourceErr != nil {
		return nil, wrapProbeSetupError(sourceErr)
	}
	if t.SrcIP == nil {
		return nil, errors.New("cannot determine local IPv6 address")
	}

	s := internal.NewUDPSpec(
		6,
		t.ICMPMode,
		t.SrcIP,
		t.DstIP,
		t.DstPort,
	)
	s.SourceDevice = t.SourceDevice
	s.FWMark, s.FWMarkSet = t.FWMark, t.FWMarkSet

	closeSpec := sync.OnceFunc(s.Close)
	defer closeSpec()
	if err := s.InitICMP(); err != nil {
		return nil, wrapProbeSetupError(err)
	}
	if err := s.InitUDP(); err != nil {
		return nil, wrapProbeSetupError(err)
	}

	sigCtx, stop := traceSignalContext(t.Context)
	ctx, cancel := context.WithCancelCause(sigCtx)
	defer stop()
	defer cancel(nil)
	t.final.Store(-1)

	workerN := 16
	for i := 0; i < workerN; i++ {
		t.wg.Add(1)
		go t.matchWorker(ctx)
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		if err := s.ListenICMP(ctx, t.readyICMP, func(msg internal.ReceivedMessage, finish time.Time, data []byte) {
			t.handleICMPMessage(msg, finish, data)
		},
		); err != nil {
			cancel(wrapProbeSetupError(err))
		}
	}()
	if err := t.waitAllReady(ctx); err != nil {
		cancel(err)
		closeSpec()
		t.wg.Wait()
		return &t.res, err
	}
	t.wg.Add(1)
	go t.PrintFunc(ctx, cancel)

	t.sem = semaphore.NewWeighted(int64(t.ParallelRequests))

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		// 立即启动 BeginHop 对应的 TTL 组
		t.launchTTL(ctx, cancel, s, t.BeginHop)

		for ttl := t.BeginHop + 1; ttl <= t.MaxHops; ttl++ {
			// 之后按 TTLInterval 周期启动后续 TTL 组
			if !waitForTraceDelay(ctx, time.Millisecond*time.Duration(t.TTLInterval)) {
				return
			}

			// 如果到达最终跳，则退出
			if f := t.final.Load(); f != -1 && ttl > int(f) {
				t.res.markTTLLaunchDone(ttl)
				return
			}

			// 并发启动这个 TTL 的所有测量
			t.launchTTL(ctx, cancel, s, ttl)
		}
	}()

	<-ctx.Done()
	stop()
	t.wg.Wait()

	final := int(t.final.Load())
	if final == -1 {
		final = t.MaxHops
	}
	t.res.reduce(final)

	if cause := context.Cause(ctx); !errors.Is(cause, errNaturalDone) {
		return &t.res, cause
	}
	return &t.res, nil
}

func (t *UDPTracerIPv6) handleICMPMessage(msg internal.ReceivedMessage, finish time.Time, data []byte) {
	mpls := extractMPLS(msg, t.DisableMPLS)

	header, err := util.GetICMPResponsePayloadForProtocol(data, byte(layers.IPProtocolUDP))
	if err != nil {
		return
	}

	srcPort, dstPort, err := util.GetUDPPorts(header)
	if err != nil {
		return
	}

	if dstPort != t.DstPort {
		return
	}

	seq, err := util.GetUDPSeqv6(header)
	if err != nil {
		return
	}

	// 非阻塞投递；如果队列已满则直接丢弃该任务
	select {
	case t.matchQ <- matchTask{
		srcPort: srcPort, seq: seq, peer: msg.Peer, finish: finish, mpls: mpls, response: probeResponseFromICMPForMethod(msg.ICMP, UDPTrace),
	}:
	default:
		// 丢弃以避免阻塞抓包循环
	}
}

func (t *UDPTracerIPv6) send(ctx context.Context, s *internal.UDPSpec, ttl, i int) error {
	if t.ttlComp(ttl) {
		// 快路径短路：若该 TTL 已完成，直接返回避免竞争信号量与无谓发包
		t.res.settleAttemptAndCommit(ctx, ttl, i, t.NumMeasurements, &t.final)
		return nil
	}

	if err := acquireTraceSemaphore(ctx, t.sem); err != nil {
		return err
	}
	defer t.sem.Release(1)

	if f := t.final.Load(); f != -1 && ttl > int(f) {
		t.res.settleAttempt(ttl, i)
		return nil
	}

	if t.ttlComp(ttl) {
		// 竞态兜底：获取信号量期间可能已完成，再次检查以避免冗余发包
		t.res.settleAttemptAndCommit(ctx, ttl, i, t.NumMeasurements, &t.final)
		return nil
	}

	// 将 TTL 编码到高 8 位；将索引 i 编码到低 8 位
	seq := (ttl << 8) | (i & 0xFF)

	SrcPort, err := t.ports.sourcePort(ctx, t.Config, t.SrcIP, UDPTrace)
	if err != nil {
		return err
	}

	ipHeader := &layers.IPv6{
		Version:      6,
		SrcIP:        t.SrcIP,
		DstIP:        t.DstIP,
		NextHeader:   layers.IPProtocolUDP,
		HopLimit:     uint8(ttl),
		TrafficClass: uint8(t.TOS),
	}

	udpHeader := &layers.UDP{
		SrcPort: layers.UDPPort(SrcPort),
		DstPort: layers.UDPPort(t.DstPort),
	}

	desiredPayloadSize := resolveProbePayloadSize(UDPTrace, t.DstIP, t.PktSize, t.RandomPacketSize)
	payload := make([]byte, desiredPayloadSize)

	// 设置随机种子
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	for k := 2; k < desiredPayloadSize; k++ {
		payload[k] = byte(r.Intn(256))
	}

	// 通过 payload[0:2] 补偿，使 UDP.Checksum 精确等于 seq
	if err := util.MakePayloadWithTargetChecksum(payload, t.SrcIP, t.DstIP, SrcPort, t.DstPort, uint16(seq)); err != nil {
		return err
	}

	// 登记 pending，并启动超时守护
	t.markPending(seq)
	t.wg.Add(1)
	go func(seq, ttl, i int) {
		defer t.wg.Done()
		if !waitForTraceDelay(ctx, t.Timeout) {
			_ = t.clearPending(seq)
			t.res.settleAttempt(ttl, i)
			return
		}
		if !t.clearPending(seq) {
			return
		}

		h := Hop{
			Success: false,
			Address: nil,
			TTL:     ttl,
			RTT:     0,
			Error:   errHopLimitTimeout,
		}

		t.res.addTimeout(h, &t.final, i, t.NumMeasurements, t.MaxAttempts)
		t.dropSent(seq)
	}(seq, ttl, i)

	start, err := s.SendUDP(ctx, ipHeader, udpHeader, payload)
	if err != nil {
		_ = t.clearPending(seq)
		return err
	}
	t.storeSent(seq, SrcPort, start)
	return nil
}
