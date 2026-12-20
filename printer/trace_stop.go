package printer

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/fatih/color"

	"github.com/nxtrace/NTrace-core/trace"
	"github.com/nxtrace/NTrace-core/util"
)

type traceStopLine struct {
	status    string
	responses string
	suffix    string
}

// MaskTraceStopDestination applies the destination privacy setting to a display copy.
func MaskTraceStopDestination(reason *trace.StopReason, dstIP net.IP) *trace.StopReason {
	if !util.EnableHidDstIP || reason == nil || len(reason.Responses) == 0 || dstIP == nil {
		return reason
	}
	dst := dstIP.String()
	masked := util.HideIPPart(dst)
	display := *reason
	display.Responses = slices.Clone(reason.Responses)
	for i, response := range display.Responses {
		if response == dst {
			display.Responses[i] = masked
		} else if detail, ok := strings.CutSuffix(response, " from "+dst); ok {
			display.Responses[i] = detail + " from " + masked
		}
	}
	return &display
}

func formatTraceStopResponses(reason *trace.StopReason) string {
	responses := strings.Join(reason.Responses, ", ")
	missing := make([]string, 0, len(reason.Markers))
	seen := make(map[string]struct{}, len(reason.Markers))
	for _, marker := range reason.Markers {
		if marker == "" {
			continue
		}
		if _, ok := seen[marker]; ok {
			continue
		}
		seen[marker] = struct{}{}
		markerToken := "(" + marker + ")"
		found := false
		for _, response := range reason.Responses {
			if strings.Contains(response, markerToken) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, marker)
		}
	}
	if len(missing) == 0 {
		return responses
	}
	markers := strings.Join(missing, " ")
	if responses == "" {
		return markers
	}
	return responses + " (" + markers + ")"
}

func buildTraceStopLine(reason *trace.StopReason) (traceStopLine, bool) {
	if reason == nil {
		return traceStopLine{}, false
	}

	line := traceStopLine{}
	switch reason.Reason {
	case trace.StopReasonDestination:
		line.status = "Destination Reached"
		line.responses = formatTraceStopResponses(reason)
	case trace.StopReasonUnreachable:
		line.status = "No Continuing Route Observed"
		line.responses = formatTraceStopResponses(reason)
	case trace.StopReasonMaxHops:
		line.status = "Maximum Hops Reached"
		line.suffix = " (No Destination Response)"
	default:
		line.status = reason.Reason
	}
	return line, true
}

func (line traceStopLine) plain(hop int) string {
	responses := ""
	if line.responses != "" {
		responses = " (" + line.responses + ")"
	}
	return fmt.Sprintf("Trace Stopped: %s at Hop %d%s%s", line.status, hop, responses, line.suffix)
}

// FormatTraceStopReason returns the canonical plain-text stop line without a trailing newline.
func FormatTraceStopReason(reason *trace.StopReason) string {
	line, ok := buildTraceStopLine(reason)
	if !ok {
		return ""
	}
	return line.plain(reason.Hop)
}

// WriteTraceStopReason writes the canonical plain-text stop line.
func WriteTraceStopReason(w io.Writer, reason *trace.StopReason) error {
	line := FormatTraceStopReason(reason)
	if line == "" {
		return nil
	}
	_, err := fmt.Fprintln(w, line)
	return err
}

// PrintTraceStopReason writes a styled stop line to the terminal output.
func PrintTraceStopReason(reason *trace.StopReason) error {
	line, ok := buildTraceStopLine(reason)
	if !ok {
		return nil
	}

	label := color.New(color.FgWhite, color.Bold).Sprint("Trace Stopped:")
	hop := color.New(color.FgCyan, color.Bold).Sprintf("Hop %d", reason.Hop)
	statusColor := color.FgYellow
	switch reason.Reason {
	case trace.StopReasonDestination:
		statusColor = color.FgGreen
	case trace.StopReasonUnreachable:
		statusColor = color.FgRed
	}
	status := color.New(statusColor, color.Bold).Sprint(line.status)
	responses := ""
	if line.responses != "" {
		responses = fmt.Sprintf(" (%s)", color.New(color.FgWhite).Sprint(line.responses))
	}
	_, err := fmt.Fprintf(color.Output, "%s %s at %s%s%s\n", label, status, hop, responses, line.suffix)
	return err
}
