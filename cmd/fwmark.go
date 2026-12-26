package cmd

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/nxtrace/NTrace-core/trace"
)

func parseFWMark(value string, explicit bool) (uint32, error) {
	if !explicit {
		return 0, nil
	}
	base := 10
	digits := value
	if strings.HasPrefix(digits, "0x") || strings.HasPrefix(digits, "0X") {
		base, digits = 16, digits[2:]
	}
	if digits == "" {
		return 0, fmt.Errorf("--fwmark requires a decimal or hexadecimal uint32")
	}
	for _, c := range digits {
		if (c >= '0' && c <= '9') || (base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
			continue
		}
		return 0, fmt.Errorf("invalid --fwmark %q: expected decimal or hexadecimal uint32", value)
	}
	mark, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid --fwmark %q: expected 0..4294967295", value)
	}
	return uint32(mark), nil
}

func containsFWMarkFlag(args []string) bool {
	return firstProbeFlag(args, "--fwmark") != ""
}

// Standalone parsers have their own short options. In particular, DNS -d
// takes no value, unlike the main parser's -d/--data-provider.
func containsStandalonePingFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		name, _, _ := strings.Cut(arg, "=")
		if name == "--icmp-unprivileged" {
			return true
		}
	}
	return false
}

func firstProbeFlag(args []string, flags ...string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, _, inline := strings.Cut(arg, "=")
		if slices.Contains(flags, name) {
			return name
		}
		if strings.HasPrefix(arg, "-") && !inline && doctorValueOption(strings.TrimLeft(name, "-")) {
			i++
		}
	}
	return ""
}

func validateFWMarkMode(explicit bool, unsupported map[string]bool) error {
	if !explicit {
		return nil
	}
	if err := trace.ValidateFWMarkPlatform(true); err != nil {
		return err
	}
	for name, active := range unsupported {
		if active {
			return fmt.Errorf("--fwmark cannot be combined with %s; only local traceroute and MTR are supported", name)
		}
	}
	return nil
}

var errInvalidPingSource = errors.New("--source must be a usable IP address matching the target family")

func resolveCLIProbeSource(method trace.Method, cfg trace.Config) (trace.Config, error) {
	if src := strings.TrimSpace(cfg.SrcAddr); cfg.ICMPUnprivileged && src != "" {
		ip := net.ParseIP(src)
		if ip == nil || ip.IsUnspecified() || (ip.To4() == nil) != (cfg.DstIP.To4() == nil) {
			return cfg, errInvalidPingSource
		}
	}
	// Resolve policy-routed sources before the legacy UDP fallback. In particular,
	// a nonzero TOS may select a different Linux route and source without a mark.
	normalized, err := trace.NormalizeExplicitSourceConfig(method, cfg)
	if err != nil {
		return cfg, err
	}
	src, _, err := trace.ResolveConfiguredSrcAddr(normalized.DstIP, normalized.SrcAddr, normalized.SourceDevice)
	if err != nil {
		return cfg, err
	}
	if cfg.ICMPUnprivileged && src == "" {
		return cfg, fmt.Errorf("cannot determine local IP for ICMP ping to %s", cfg.DstIP)
	}
	normalized.SrcAddr = src
	return normalized, nil
}
