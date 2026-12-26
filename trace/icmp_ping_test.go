package trace

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPingRejectsUnsupportedConfigBeforeDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cfg := Config{Context: ctx, DstIP: net.IPv4(127, 0, 0, 1), ICMPUnprivileged: true}
	for _, method := range []Method{TCPTrace, UDPTrace, ICMPTrace} {
		cfg.FWMarkSet = method == ICMPTrace // An explicit zero is also incompatible.
		_, traceErr := Traceroute(method, cfg)
		mtrErr := RunMTR(ctx, method, cfg, MTROptions{HopInterval: time.Second}, nil)
		rawErr := RunMTRRaw(ctx, method, cfg, MTRRawOptions{}, nil)
		for _, err := range []error{traceErr, mtrErr, rawErr} {
			if !IsInitializationError(err) || !strings.Contains(err.Error(), "--icmp-unprivileged") {
				t.Errorf("%s accepted incompatible backend: %v", method, err)
			}
		}
	}
}
