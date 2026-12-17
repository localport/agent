package launcher

import (
	"context"
	"time"
)

// ListenRetrying calls listen until it succeeds or ctx ends, and then returns
// ctx's error. Each failure goes to onFail with the wait before the next try,
// which starts at first and doubles up to most.
func ListenRetrying[L any](ctx context.Context, first, most time.Duration, listen func() (L, error), onFail func(err error, retryIn time.Duration)) (L, error) {
	wait := first
	for {
		ln, err := listen()
		if err == nil {
			return ln, nil
		}
		onFail(err, wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			var zero L
			return zero, ctx.Err()
		case <-t.C:
		}
		wait = min(2*wait, most)
	}
}
