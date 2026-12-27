package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/akamensky/argparse"
)

func TestPingSocketRejectsParsedModesAfterSeparator(t *testing.T) {
	for _, args := range [][]string{{"--deploy"}, {"--file", "targets"}, {"--from", "Tokyo"}, {"--fwmark=0"}} {
		p := argparse.NewParser("nexttrace", "")
		p.Flag("", "icmp-unprivileged", nil)
		registerWebUIFlagsWithAvailability(p, true)
		p.String("", "file", nil)
		registerGlobalpingFlagWithAvailability(p, true)
		p.String("", "fwmark", nil)
		p.StringPositional(nil)
		if err := p.Parse(append([]string{"nexttrace", "--icmp-unprivileged", "--"}, args...)); err != nil {
			t.Fatal(err)
		}
		flag, _, _ := strings.Cut(args[0], "=")
		if err := validateParsedPingSocketFlags(p, ""); err == nil || !strings.Contains(err.Error(), flag) {
			t.Fatalf("expected conflict with %s, got %v", flag, err)
		}
	}
}

func TestPingSocketRejectsStandaloneOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--dns", "-d", "--icmp-unprivileged=true", "example.com"},
		{"-l", "-q", "--icmp-unprivileged", "example.com"},
		{"--speed", "-q", "--icmp-unprivileged"},
	} {
		var out, diag bytes.Buffer
		var handled bool
		var code int
		if args[0] == "--speed" {
			handled, code = maybeRunSpeedModeWithAvailability(true, args, &out, &diag)
		} else {
			handled, code = maybeRunDNSModeWithAvailability(true, args, &out, &diag, nil)
		}
		if !handled || code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "--icmp-unprivileged") {
			t.Fatalf("%v: handled=%t exit=%d stdout=%q stderr=%q", args, handled, code, out.String(), diag.String())
		}
	}
	if containsStandalonePingFlag([]string{"--dns", "--", "--icmp-unprivileged"}) {
		t.Fatal("a positional argument was treated as a probe option")
	}
}

func TestPingSocketRejectsOptionParsedAsTarget(t *testing.T) {
	p := argparse.NewParser("ntr", "")
	p.Flag("", "icmp-unprivileged", nil)
	registerTracerouteOutputFlagsWithAvailability(p, false)
	target := p.StringPositional(nil)
	if err := p.Parse([]string{"ntr", "--icmp-unprivileged", "--table"}); err != nil {
		t.Fatal(err)
	}
	if err := validateParsedPingSocketFlags(p, *target); err == nil || !strings.Contains(err.Error(), "--table") {
		t.Fatalf("unexpected NTR target %q, err=%v", *target, err)
	}
}

func TestPingSocketMTRSourceValidation(t *testing.T) {
	for _, src := range []string{"::1", "invalid", "0.0.0.0"} {
		opts := testMTRJSONOptions()
		opts.Target = "127.0.0.1"
		opts.Config.ICMPUnprivileged = true
		opts.Config.BeginHop = 1
		opts.Config.SrcAddr = src
		opts.Config.TOS = 184
		var out, diag bytes.Buffer
		code := runMTRJSON(t.Context(), opts, &out, &diag)
		events := decodeMTRJSON(t, out.Bytes())
		var failure struct{ Stage string }
		if code != 2 || len(events) != 2 || json.Unmarshal(events[1]["error"], &failure) != nil || failure.Stage != "validation" {
			t.Fatalf("source=%q exit=%d stdout=%s stderr=%s", src, code, out.String(), diag.String())
		}
	}
}

func TestPingSocketMTRHopValidation(t *testing.T) {
	for _, hops := range [][2]int{{0, 4}, {1, 256}, {5, 4}} {
		opts := testMTRJSONOptions()
		opts.Target = "127.0.0.1"
		opts.Config.ICMPUnprivileged = true
		opts.Config.BeginHop, opts.Config.MaxHops = hops[0], hops[1]
		var out, diag bytes.Buffer
		code := runMTRJSON(t.Context(), opts, &out, &diag)
		events := decodeMTRJSON(t, out.Bytes())
		var failure struct{ Stage, Message string }
		if code != 2 || len(events) != 2 || json.Unmarshal(events[1]["error"], &failure) != nil ||
			failure.Stage != "validation" || !strings.Contains(failure.Message, "--first") {
			t.Fatalf("hops=%v exit=%d stdout=%s stderr=%s", hops, code, out.String(), diag.String())
		}
	}
}
