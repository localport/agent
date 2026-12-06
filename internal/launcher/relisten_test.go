package launcher

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// A failing listen is retried with a doubling, capped wait until it succeeds.
func TestListenRetryingRetriesUntilItHolds(t *testing.T) {
	taken := errors.New("taken")
	calls := 0
	var waits []time.Duration
	got, err := ListenRetrying(context.Background(), time.Millisecond, 3*time.Millisecond,
		func() (string, error) {
			if calls++; calls < 4 {
				return "", taken
			}
			return "held", nil
		},
		func(err error, retryIn time.Duration) {
			if !errors.Is(err, taken) {
				t.Errorf("onFail(%v), want the listen's error", err)
			}
			waits = append(waits, retryIn)
		})
	if err != nil || got != "held" {
		t.Fatalf("ListenRetrying = %q, %v; want held", got, err)
	}
	if want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}; !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
}

// The context's end stops the retries.
func TestListenRetryingStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, err := ListenRetrying(ctx, time.Hour, time.Hour,
		func() (int, error) { return 0, errors.New("taken") },
		func(error, time.Duration) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ListenRetrying after cancel = %v, want context.Canceled", err)
	}
}
