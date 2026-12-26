//go:build linux && !android

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Linux publishes an ICMP error to MSG_ERRQUEUE and sk_err separately. On a
// shared socket a later send can report the previous packet's errno, which is
// indistinguishable from a local route error. Bind one socket per probe so
// no send can inherit another probe's errors, including at sequence wrap.
type pingProbe struct {
	spec *ICMPSpec
	dst  unix.Sockaddr
	id   uint16
	seq  uint16
}

// PingSource asks the kernel to select a source using the same protocol,
// device and traffic class as the probes. Datagram connect sends no Echo.
func PingSource(dst net.IP, device string, tos int) (string, error) {
	version, src := 4, net.IPv4zero
	if dst.To4() == nil {
		version, src = 6, net.IPv6unspecified
	}
	spec := NewICMPSpec(version, 0, 0, src, dst)
	spec.SourceDevice = device
	p := pingProbe{spec: spec}
	f, err := p.open(1, tos)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd())
	if err := unix.Connect(fd, p.dst); err != nil {
		return "", fmt.Errorf("connect ping socket to %s: %w", dst, err)
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		return "", fmt.Errorf("read ping socket source: %w", err)
	}
	switch a := local.(type) {
	case *unix.SockaddrInet4:
		return net.IP(a.Addr[:]).String(), nil
	case *unix.SockaddrInet6:
		return net.IP(a.Addr[:]).String(), nil
	default:
		return "", fmt.Errorf("unexpected ping socket address %T", local)
	}
}

func (s *ICMPSpec) Ping(ctx context.Context, seq uint16, ttl, tos, size int, timeout time.Duration) (ReceivedMessage, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return ReceivedMessage{}, 0, err
	}
	if s.FWMarkSet {
		return ReceivedMessage{}, 0, &InitializationError{Err: errors.New("ping sockets do not support --fwmark")}
	}
	p := pingProbe{spec: s, seq: seq}
	f, err := p.open(ttl, tos)
	if err != nil {
		return ReceivedMessage{}, 0, &InitializationError{Err: err}
	}
	defer func() { _ = f.Close() }()
	raw, err := f.SyscallConn()
	if err != nil {
		return ReceivedMessage{}, 0, &InitializationError{Err: err}
	}
	stop := context.AfterFunc(ctx, func() { _ = f.SetDeadline(time.Now()) })
	defer stop()

	if timeout > 0 {
		if err := f.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return ReceivedMessage{}, 0, &InitializationError{Err: err}
		}
	}
	start, err := p.send(ctx, raw, size)
	if err != nil {
		return ReceivedMessage{}, 0, fmt.Errorf("send ICMP ping to %s: %w", s.DstIP, err)
	}
	deadline := start.Add(timeout)
	if err := f.SetReadDeadline(deadline); err != nil {
		return ReceivedMessage{}, 0, &InitializationError{Err: err}
	}
	msg, err := p.wait(ctx, raw, deadline)
	if err != nil {
		return ReceivedMessage{}, 0, err
	}
	rtt := time.Since(start)
	if msg.Peer == nil || rtt > timeout {
		return ReceivedMessage{}, 0, nil
	}
	return msg, rtt, nil
}

func (p *pingProbe) open(ttl, tos int) (*os.File, error) {
	s := p.spec
	family, protocol := unix.AF_INET, unix.IPPROTO_ICMP
	var src unix.Sockaddr
	if s.IPVersion == 6 {
		family, protocol = unix.AF_INET6, unix.IPPROTO_ICMPV6
		local, remote := s.SrcIP.To16(), s.DstIP.To16()
		if local == nil || remote == nil || s.SrcIP.To4() != nil || s.DstIP.To4() != nil {
			return nil, fmt.Errorf("invalid IPv6 ping socket address")
		}
		src = &unix.SockaddrInet6{Addr: [16]byte(local)}
		p.dst = &unix.SockaddrInet6{Addr: [16]byte(remote)}
	} else {
		local, remote := s.SrcIP.To4(), s.DstIP.To4()
		if local == nil || remote == nil {
			return nil, fmt.Errorf("invalid IPv4 ping socket address")
		}
		src = &unix.SockaddrInet4{Addr: [4]byte(local)}
		p.dst = &unix.SockaddrInet4{Addr: [4]byte(remote)}
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, protocol)
	if err != nil {
		if err == unix.EACCES || err == unix.EPERM {
			return nil, fmt.Errorf("open IPv%d ping socket: %w; check process groups, net.ipv4.ping_group_range in this network namespace and sandbox restrictions", s.IPVersion, err)
		}
		return nil, fmt.Errorf("open IPv%d ping socket: %w", s.IPVersion, err)
	}
	if err := p.configure(fd, src, ttl, tos); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "icmp-ping"), nil
}

func (p *pingProbe) configure(fd int, src unix.Sockaddr, ttl, tos int) error {
	level, recvErr, hopOpt, tosOpt := unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_TTL, unix.IP_TOS
	if p.spec.IPVersion == 6 {
		level, recvErr, hopOpt, tosOpt = unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_UNICAST_HOPS, unix.IPV6_TCLASS
	}
	if dev := p.spec.SourceDevice; dev != "" {
		if err := unix.BindToDevice(fd, dev); err != nil {
			return fmt.Errorf("bind ping socket to %q: %w", dev, err)
		}
	}
	if err := unix.SetsockoptInt(fd, level, recvErr, 1); err != nil {
		return fmt.Errorf("enable IPv%d ping error queue: %w", p.spec.IPVersion, err)
	}
	if err := unix.SetsockoptInt(fd, level, tosOpt, tos); err != nil {
		return fmt.Errorf("set TOS/Traffic Class: %w", err)
	}
	if err := unix.SetsockoptInt(fd, level, hopOpt, ttl); err != nil {
		return fmt.Errorf("set TTL/Hop Limit: %w", err)
	}
	if err := unix.Bind(fd, src); err != nil {
		return fmt.Errorf("bind ping socket to %s: %w", p.spec.SrcIP, err)
	}
	// The bound port is the Echo ID that Linux puts on the wire.
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return fmt.Errorf("read ping socket ID: %w", err)
	}
	switch a := addr.(type) {
	case *unix.SockaddrInet4:
		p.id = uint16(a.Port)
	case *unix.SockaddrInet6:
		p.id = uint16(a.Port)
	}
	return nil
}

func (p *pingProbe) send(ctx context.Context, raw syscall.RawConn, size int) (time.Time, error) {
	// The kernel computes the checksum for both families.
	packet := make([]byte, 8+size)
	packet[0] = byte(ipv4.ICMPTypeEcho)
	if p.spec.IPVersion == 6 {
		packet[0] = byte(ipv6.ICMPTypeEchoRequest)
	}
	binary.BigEndian.PutUint16(packet[4:], p.id)
	binary.BigEndian.PutUint16(packet[6:], p.seq)
	if size >= 3 {
		copy(packet[len(packet)-3:], "ntr")
	}
	var start time.Time
	var sendErr error
	err := raw.Write(func(fd uintptr) bool {
		for {
			if sendErr = ctx.Err(); sendErr != nil {
				return true
			}
			start = time.Now()
			sendErr = unix.Sendto(int(fd), packet, unix.MSG_DONTWAIT, p.dst)
			if sendErr != unix.EINTR {
				return sendErr != unix.EAGAIN
			}
		}
	})
	if err != nil {
		return time.Time{}, err
	}
	return start, sendErr
}

func (p *pingProbe) wait(ctx context.Context, raw syscall.RawConn, deadline time.Time) (ReceivedMessage, error) {
	var msg ReceivedMessage
	read := func(fd uintptr) bool {
		if ctx.Err() != nil {
			return true
		}
		normal := p.receive(int(fd), 0)
		if normal.Peer != nil {
			msg = normal
			return true
		}
		// A normal read may report the queued ICMP errno first. Only the
		// extended error carries the sender and the original Echo header.
		msg = p.receive(int(fd), unix.MSG_ERRQUEUE)
		if msg.Err == unix.EAGAIN {
			msg = normal
		}
		return msg.Err != unix.EAGAIN
	}
	for time.Now().Before(deadline) {
		err := raw.Read(read)
		if err != nil && ctx.Err() == nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			// An EPOLLERR-only wakeup can make Go's poller reject the read
			// before invoking the callback. Check the queued datagram directly.
			var ready bool
			if raw.Control(func(fd uintptr) { ready = read(fd) }) == nil && ready {
				err = nil
			}
		}
		switch {
		case ctx.Err() != nil:
			return ReceivedMessage{}, ctx.Err()
		case errors.Is(err, os.ErrDeadlineExceeded):
			return ReceivedMessage{}, nil
		case err != nil:
			return ReceivedMessage{}, err
		case msg.Err != nil:
			return ReceivedMessage{}, fmt.Errorf("receive ICMP ping: %w", msg.Err)
		case msg.Peer != nil:
			return msg, nil
		}
	}
	return ReceivedMessage{}, nil
}

func (p *pingProbe) receive(fd, flags int) ReceivedMessage {
	var header [8]byte
	var control [256]byte
	for {
		n, oobn, received, from, err := unix.Recvmsg(fd, header[:], control[:], flags|unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return ReceivedMessage{Err: err}
		}
		if received&unix.MSG_CTRUNC != 0 {
			return ReceivedMessage{}
		}
		return p.decodePing(header[:n], from, flags == unix.MSG_ERRQUEUE, control[:oobn])
	}
}

func (p *pingProbe) decodePing(header []byte, from unix.Sockaddr, queued bool, control []byte) ReceivedMessage {
	s := p.spec
	var result ReceivedMessage
	if queued {
		result = p.decodePingError(control)
		if result.Peer == nil {
			return result
		}
	}

	var peer net.IP
	switch addr := from.(type) {
	case *unix.SockaddrInet4:
		peer = addr.Addr[:]
	case *unix.SockaddrInet6:
		peer = addr.Addr[:]
	}
	if !peer.Equal(s.DstIP) || len(header) < 8 || header[1] != 0 ||
		binary.BigEndian.Uint16(header[4:]) != p.id || binary.BigEndian.Uint16(header[6:]) != p.seq {
		return ReceivedMessage{}
	}
	request, reply := byte(ipv4.ICMPTypeEcho), byte(ipv4.ICMPTypeEchoReply)
	if s.IPVersion == 6 {
		request, reply = byte(ipv6.ICMPTypeEchoRequest), byte(ipv6.ICMPTypeEchoReply)
	}
	if (queued && header[0] != request) || (!queued && header[0] != reply) {
		return ReceivedMessage{}
	}
	if !queued {
		result.Peer = &net.IPAddr{IP: peer}
		result.ICMP = classifyICMPResponse(s.IPVersion, int(reply), 0, 0)
	}
	return result
}

func (p *pingProbe) decodePingError(control []byte) ReceivedMessage {
	version := p.spec.IPVersion
	// msg_name is the original destination. The router follows the
	// sock_extended_err as a native sockaddr (SO_EE_OFFENDER).
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return ReceivedMessage{}
	}
	for _, cm := range messages {
		v4 := version == 4 && cm.Header.Level == unix.IPPROTO_IP && cm.Header.Type == unix.IP_RECVERR
		v6 := version == 6 && cm.Header.Level == unix.IPPROTO_IPV6 && cm.Header.Type == unix.IPV6_RECVERR
		if !v4 && !v6 {
			continue
		}
		var ee unix.SockExtendedErr
		n, err := binary.Decode(cm.Data, binary.NativeEndian, &ee)
		if err != nil {
			continue
		}
		if ee.Origin == unix.SO_EE_ORIGIN_LOCAL {
			return ReceivedMessage{Err: fmt.Errorf("local ping error: %w", unix.Errno(ee.Errno))}
		}
		if (v4 && ee.Origin != unix.SO_EE_ORIGIN_ICMP) || (v6 && ee.Origin != unix.SO_EE_ORIGIN_ICMP6) {
			continue
		}
		var peer net.IP
		switch {
		case v4 && (ee.Type == 3 || ee.Type == 11 || ee.Type == 12):
			var addr unix.RawSockaddrInet4
			if _, err := binary.Decode(cm.Data[n:], binary.NativeEndian, &addr); err != nil || addr.Family != unix.AF_INET {
				continue
			}
			peer = addr.Addr[:]
		case v6 && ee.Type >= 1 && ee.Type <= 4:
			var addr unix.RawSockaddrInet6
			if _, err := binary.Decode(cm.Data[n:], binary.NativeEndian, &addr); err != nil || addr.Family != unix.AF_INET6 {
				continue
			}
			peer = addr.Addr[:]
		default:
			continue
		}
		if !peer.IsUnspecified() {
			return ReceivedMessage{
				Peer: &net.IPAddr{IP: peer},
				ICMP: classifyICMPResponse(version, int(ee.Type), int(ee.Code), int(ee.Info)),
			}
		}
	}
	return ReceivedMessage{}
}
