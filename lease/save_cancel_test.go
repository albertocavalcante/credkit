package lease_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/lease"
	"github.com/albertocavalcante/credkit/secret"
)

// A provider that rotates refresh tokens has already spent the old one when
// Renew returns, so the new session must be saved even after Ctrl-C.
func TestNewSessionIsSavedAfterCancellation(t *testing.T) {
	for _, source := range []lease.Source{lease.Renewed, lease.SignedIn} {
		t.Run(source.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			obtained := session{User: "alice", Token: "invented-new", Expires: t0.Add(time.Hour)}
			obtain := func() (session, error) { cancel(); return obtained, nil }
			h := newHarness(t, newMem(), func(c *lease.Config[session]) {
				c.SignIn = func(context.Context) (session, error) { return obtain() }
				if source == lease.Renewed {
					c.Renew = func(context.Context, session) (session, error) { return obtain() }
				}
			})
			if source == lease.Renewed {
				h.seed(t, session{User: "alice", Token: "invented-old", Expires: t0})
			}
			l, err := h.provider.Acquire(ctx)
			if err != nil || l.Source() != source || len(l.Warnings()) != 0 {
				t.Fatalf("source=%v warnings=%v err=%v", l.Source(), l.Warnings(), err)
			}
			next, err := h.provider.Acquire(t.Context())
			if err != nil || next.Source() != lease.FromCache || next.Session().Token != "invented-new" {
				t.Fatalf("next source=%v err=%v", next.Source(), err)
			}
		})
	}
}

// hangingPut never finishes a write on its own.
type hangingPut struct{ *memStore }

func (hangingPut) Put(ctx context.Context, _ secret.Key, _ []byte) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestSaveAfterCancellationIsBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := newHarness(t, hangingPut{newMem()}, func(c *lease.Config[session]) {
		c.CleanupWait = 20 * time.Millisecond
		c.SignIn = func(context.Context) (session, error) {
			time.AfterFunc(10*time.Millisecond, cancel)
			return session{User: "alice", Expires: t0.Add(time.Hour)}, nil
		}
	})
	l, err := h.provider.Acquire(ctx)
	if err != nil || !errors.Is(errors.Join(l.Warnings()...), lease.ErrBackendUnavailable) {
		t.Fatalf("err=%v", err)
	}
}

// slowPut takes longer to write than the test's CleanupWait.
type slowPut struct{ *memStore }

func (s slowPut) Put(ctx context.Context, k secret.Key, v []byte) error {
	select {
	case <-time.After(100 * time.Millisecond):
		return s.memStore.Put(ctx, k, v)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A keychain may be waiting for the user to unlock it, so the grace period
// starts only once the context ends.
func TestSaveIsNotBoundedWhileTheContextIsLive(t *testing.T) {
	h := newHarness(t, slowPut{newMem()}, func(c *lease.Config[session]) {
		c.CleanupWait = time.Millisecond
		c.SignIn = func(context.Context) (session, error) {
			return session{User: "alice", Expires: t0.Add(time.Hour)}, nil
		}
	})
	l, err := h.provider.Acquire(t.Context())
	if err != nil || len(l.Warnings()) != 0 {
		t.Fatalf("warnings=%v err=%v", l.Warnings(), err)
	}
}
