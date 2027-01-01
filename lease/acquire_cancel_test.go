package lease_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/lease"
)

// SignIn may open a browser before it looks at the context.
func TestAcquireDoesNotSignInAfterCancellation(t *testing.T) {
	canceled := func(t *testing.T) context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		return ctx
	}
	valid := session{User: "alice", Token: "invented", Expires: t0.Add(time.Hour)}
	t.Run("cached session", func(t *testing.T) {
		h := newHarness(t, newMem())
		h.seed(t, valid)
		for _, acquire := range []func(context.Context) (*lease.Lease[session], error){h.provider.Acquire, h.provider.AcquireFresh} {
			if _, err := acquire(canceled(t)); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
		}
		if n := h.signIns.Load(); n != 0 {
			t.Errorf("signIns = %d, want 0", n)
		}
		if got, ok := h.stored(t); !ok || got.Token != "invented" {
			t.Error("the stored session changed")
		}
	})
	t.Run("during a failed renewal", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := newHarness(t, newMem(), func(c *lease.Config[session]) {
			c.Renew = func(context.Context, session) (session, error) {
				cancel()
				return session{}, errNetwork
			}
		})
		h.seed(t, session{User: "alice", Token: "invented", Expires: t0})
		if _, err := h.provider.Acquire(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if n := h.signIns.Load(); n != 0 {
			t.Errorf("signIns = %d, want 0", n)
		}
	})
}
