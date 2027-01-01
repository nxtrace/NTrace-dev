package internal

import (
	"context"
	"net"
	"sync"
	"time"
)

// Raw UDP uses one destination port. MTU holds a local UDP socket and
// increments the destination port from base through 65535, wrapping to base.
type udpFlow struct {
	bindIP net.IP // nil for a raw UDP trace
	target string
	base   int
}

func (a udpFlow) conflicts(b udpFlow) bool {
	if a.bindIP != nil && b.bindIP != nil && (a.bindIP.To4() == nil) == (b.bindIP.To4() == nil) &&
		(a.bindIP.Equal(b.bindIP) || a.bindIP.IsUnspecified() || b.bindIP.IsUnspecified()) {
		return true
	}
	if a.target != b.target {
		return false
	}
	return a.base == b.base || (a.bindIP != nil && a.base < b.base) || (b.bindIP != nil && b.base < a.base)
}

var (
	udpFlowMu sync.Mutex
	udpFlows  = make(map[int]map[*udpFlow]chan struct{})
)

func (flow *udpFlow) conflictLocked(port int) <-chan struct{} {
	for other, done := range udpFlows[port] {
		if flow.conflicts(*other) {
			return done
		}
	}
	return nil
}

func (flow *udpFlow) reserveLocked(port int) func() {
	if udpFlows[port] == nil {
		udpFlows[port] = make(map[*udpFlow]chan struct{})
	}
	done := make(chan struct{})
	udpFlows[port][flow] = done
	return func() {
		udpFlowMu.Lock()
		delete(udpFlows[port], flow)
		if len(udpFlows[port]) == 0 {
			delete(udpFlows, port)
		}
		udpFlowMu.Unlock()
		close(done)
	}
}

func TryReserveUDPFlow(target string, dstPort, srcPort int) (func(), <-chan struct{}) {
	flow := udpFlow{target: target, base: dstPort}
	udpFlowMu.Lock()
	defer udpFlowMu.Unlock()
	if busy := flow.conflictLocked(srcPort); busy != nil {
		return nil, busy
	}
	return flow.reserveLocked(srcPort), nil
}

// ListenMTUUDP coordinates only local binding and registration. The caller
// must close the socket before releasing its reservation.
func ListenMTUUDP(ctx context.Context, src, dst net.IP, srcPort, basePort int) (*net.UDPConn, func(), error) {
	network := "udp4"
	if dst.To4() == nil {
		network = "udp6"
	}
	flow := udpFlow{bindIP: src, target: dst.String(), base: basePort}
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		udpFlowMu.Lock()
		if srcPort != 0 {
			if busy := flow.conflictLocked(srcPort); busy != nil {
				udpFlowMu.Unlock()
				select {
				case <-busy:
					continue
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				}
			}
		}
		conn, err := net.ListenUDP(network, &net.UDPAddr{IP: src, Port: srcPort})
		if err != nil {
			udpFlowMu.Unlock()
			return nil, nil, err
		}
		port := conn.LocalAddr().(*net.UDPAddr).Port
		if srcPort == 0 && flow.conflictLocked(port) != nil {
			// The kernel cannot see raw UDP reservations. Retry with a
			// fresh port instead of waiting for a long-running MTR.
			_ = conn.Close()
			udpFlowMu.Unlock()
			select {
			case <-time.After(time.Millisecond):
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		release := flow.reserveLocked(port)
		udpFlowMu.Unlock()
		return conn, sync.OnceFunc(release), nil
	}
}
