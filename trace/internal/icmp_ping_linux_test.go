//go:build linux && !android

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openTestPing(t *testing.T, p *pingProbe, ttl int) syscall.RawConn {
	t.Helper()
	file, err := p.open(ttl, 0)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EPROTONOSUPPORT) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if err := file.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPingSameSequenceUsesIndependentSockets(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	spec := NewICMPSpec(4, 0, 0, ip, ip)
	old, next := pingProbe{spec: spec, seq: 1}, pingProbe{spec: spec, seq: 1}
	a, b := openTestPing(t, &old, 1), openTestPing(t, &next, 9)
	if old.id == next.id {
		t.Fatal("same Echo ID on concurrent probes")
	}
	if _, err := old.send(t.Context(), a, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := next.send(t.Context(), b, 0); err != nil {
		t.Fatal(err)
	}
	// Read the newer reply first, while the older response remains queued.
	for _, tc := range []struct {
		p   *pingProbe
		raw syscall.RawConn
		ttl int
	}{{&next, b, 9}, {&old, a, 1}} {
		if err := tc.raw.Control(func(fd uintptr) {
			if got, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL); err != nil || got != tc.ttl {
				t.Errorf("TTL=%d, want %d, err=%v", got, tc.ttl, err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		msg, err := tc.p.wait(t.Context(), tc.raw, time.Now().Add(time.Second))
		if err != nil || msg.Peer == nil || msg.ICMP.Kind != ICMPResponseEchoReply {
			t.Fatalf("id=%d msg=%+v err=%v", tc.p.id, msg, err)
		}
	}
}

type unpollablePingRead struct{ syscall.RawConn }

func (unpollablePingRead) Read(func(uintptr) bool) error {
	return errors.New("not pollable")
}

func TestPingSendDoesNotRetryMatchingQueuedErrno(t *testing.T) {
	// IP_RECVERR works on an ordinary UDP socket, even on runners without
	// ping permission. The connected peer rejects datagrams from our port.
	ip := net.IPv4(127, 0, 0, 1)
	peer, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
			t.Fatal(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	p := pingProbe{
		spec: NewICMPSpec(4, 0, 0, ip, ip), id: 42, seq: 11,
		dst: &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: peer.LocalAddr().(*net.UDPAddr).Port},
	}
	if _, err := p.send(t.Context(), raw, 0); err != nil {
		t.Fatal(err)
	}
	// Deliberately put the writer on a socket with an outstanding error.
	// Its matching queue entry must never turn a send failure into success.
	if _, err := p.send(t.Context(), raw, 0); !errors.Is(err, unix.ECONNREFUSED) {
		t.Fatalf("send failure hidden: %v", err)
	}
	msg, err := p.wait(t.Context(), unpollablePingRead{raw}, time.Now().Add(time.Second))
	if err != nil || msg.Peer == nil || msg.ICMP.Kind != ICMPResponsePortUnreachable {
		t.Fatalf("error record lost: %+v, %v", msg, err)
	}
}

type canceledPingWriter struct {
	syscall.RawConn
	cancel context.CancelFunc
}

func (w canceledPingWriter) Write(send func(uintptr) bool) error {
	w.cancel()
	return w.RawConn.Write(send)
}

func TestPingCanceledBeforeWriteDoesNotSend(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	p := pingProbe{spec: NewICMPSpec(4, 0, 0, ip, ip), seq: 65535}
	raw := openTestPing(t, &p, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := p.send(ctx, canceledPingWriter{raw, cancel}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("send after cancellation: %v", err)
	}
	if err := raw.Control(func(fd uintptr) {
		if msg := p.receive(int(fd), 0); msg.Err != unix.EAGAIN {
			t.Errorf("unexpected reply after cancellation: %+v", msg)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPingIPv6RejectsIPv4MappedAddresses(t *testing.T) {
	for _, pair := range [][2]string{{"127.0.0.1", "::1"}, {"::1", "::ffff:127.0.0.1"}} {
		s := NewICMPSpec(6, 0, 0, net.ParseIP(pair[0]), net.ParseIP(pair[1]))
		if _, _, err := s.Ping(t.Context(), 1, 1, 0, 0, time.Second); err == nil || err.Error() != "invalid IPv6 ping socket address" {
			t.Fatalf("mapped address %v: %v", pair, err)
		}
	}
}

func pingErrorControl(t *testing.T, level, option int32, ee unix.SockExtendedErr, offender any) []byte {
	t.Helper()
	size := binary.Size(ee) + binary.Size(offender)
	control := make([]byte, unix.CmsgSpace(size))
	h := unix.Cmsghdr{Level: level, Type: option}
	h.SetLen(unix.CmsgLen(size))
	if _, err := binary.Encode(control, binary.NativeEndian, h); err != nil {
		t.Fatal(err)
	}
	data := control[unix.CmsgLen(0):]
	n, err := binary.Encode(data, binary.NativeEndian, ee)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := binary.Encode(data[n:], binary.NativeEndian, offender); err != nil {
		t.Fatal(err)
	}
	return control
}

func TestPingErrorMatchesOriginalEchoAndReportsOffender(t *testing.T) {
	s := NewICMPSpec(4, 0, 0xabcd, nil, net.ParseIP("192.0.2.9"))
	c := pingProbe{spec: s, id: uint16(s.EchoID), seq: 65534}
	dst := &unix.SockaddrInet4{Addr: [4]byte{192, 0, 2, 9}}
	header := []byte{8, 0, 0, 0, 0xab, 0xcd, 0xff, 0xfe}
	control := pingErrorControl(t, unix.IPPROTO_IP, unix.IP_RECVERR,
		unix.SockExtendedErr{Origin: unix.SO_EE_ORIGIN_ICMP, Type: 11},
		unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: [4]byte{192, 0, 2, 1}})
	msg := c.decodePing(header, dst, true, control)
	if msg.Peer == nil || msg.Peer.String() != "192.0.2.1" || msg.ICMP.Kind != ICMPResponseTransit || msg.Msg != nil {
		t.Fatalf("msg=%+v", msg)
	}
	if reply := c.decodePing(header, dst, true, control[:20]); reply.Peer != nil {
		t.Fatal("truncated error reported original destination as a hop")
	}
	if reply := c.decodePing(header, &unix.SockaddrInet4{}, true, control); reply.Peer != nil {
		t.Fatal("matched an error for another destination")
	}
	c.seq--
	if reply := c.decodePing(header, dst, true, control); reply.Peer != nil {
		t.Fatal("matched a different sequence")
	}
	c.seq++
	c.id++
	if reply := c.decodePing(header, dst, true, control); reply.Peer != nil {
		t.Fatal("matched a stale echo ID")
	}
}

func TestPingIPv6UnreachableAndLocalError(t *testing.T) {
	s := NewICMPSpec(6, 0, 42, nil, net.ParseIP("2001:db8::9"))
	c := pingProbe{spec: s, id: uint16(s.EchoID), seq: 7}
	dst := &unix.SockaddrInet6{Addr: [16]byte(s.DstIP)}
	router := unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: [16]byte(net.ParseIP("2001:db8::1"))}
	control := pingErrorControl(t, unix.IPPROTO_IPV6, unix.IPV6_RECVERR,
		unix.SockExtendedErr{Origin: unix.SO_EE_ORIGIN_ICMP6, Type: 1}, router)
	msg := c.decodePing([]byte{128, 0, 0, 0, 0, 42, 0, 7}, dst, true, control)
	if msg.Peer == nil || msg.Peer.String() != "2001:db8::1" || msg.ICMP.Marker != "!N" {
		t.Fatalf("msg=%+v", msg)
	}
	control = pingErrorControl(t, unix.IPPROTO_IPV6, unix.IPV6_RECVERR,
		unix.SockExtendedErr{Origin: unix.SO_EE_ORIGIN_LOCAL, Errno: uint32(unix.EMSGSIZE)}, unix.RawSockaddrInet6{})
	msg = c.decodePing(nil, nil, true, control)
	if !errors.Is(msg.Err, unix.EMSGSIZE) || msg.Peer != nil {
		t.Fatalf("local error became a hop or timeout: %+v", msg)
	}
}
