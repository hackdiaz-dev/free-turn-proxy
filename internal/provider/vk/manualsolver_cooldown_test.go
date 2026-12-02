package vk

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func cooldownActive() bool {
	proxyPowCooldownMu.Lock()
	defer proxyPowCooldownMu.Unlock()
	return time.Until(proxyPowCooldownUntil) > 0
}

func TestRecordPowCaptureResult(t *testing.T) {
	t.Cleanup(func() { recordPowCaptureResult(nil) })

	tests := []struct {
		name      string
		preFailed bool
		err       error
		want      bool
	}{
		{"success clears", true, nil, false},
		{"canceled does not start", false, context.Canceled, false},
		{"wrapped canceled does not start", false, fmt.Errorf("capture: %w", context.Canceled), false},
		{"canceled preserves existing", true, context.Canceled, true},
		{"deadline starts", false, context.DeadlineExceeded, true},
		{"other starts", false, errors.New("boom"), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recordPowCaptureResult(nil)
			if tc.preFailed {
				recordPowCaptureResult(errors.New("previous failure"))
			}
			recordPowCaptureResult(tc.err)
			if got := cooldownActive(); got != tc.want {
				t.Fatalf("cooldown active = %v, want %v", got, tc.want)
			}
		})
	}
}
