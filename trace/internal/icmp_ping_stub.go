//go:build !linux || android

package internal

import (
	"context"
	"errors"
	"time"
)

func (*ICMPSpec) Ping(context.Context, uint16, int, int, int, time.Duration) (ReceivedMessage, time.Duration, error) {
	return ReceivedMessage{}, 0, errors.New("--icmp-unprivileged requires Linux")
}
