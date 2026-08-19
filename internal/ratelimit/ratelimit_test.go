package ratelimit

import (
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)}
}

func TestLimiterAllowsUpToTheBurst(t *testing.T) {
	clock := newClock()
	l := New(3)
	l.now = clock.now

	for i := range 3 {
		if ok, _ := l.Allow("1.2.3.4"); !ok {
			t.Fatalf("request %d was rejected", i+1)
		}
	}
	ok, retryAfter := l.Allow("1.2.3.4")
	if ok {
		t.Fatal("the fourth request should have been rejected")
	}
	if retryAfter <= 0 {
		t.Errorf("retryAfter = %s, want a positive duration", retryAfter)
	}
}

func TestLimiterRefillsOverTime(t *testing.T) {
	clock := newClock()
	l := New(60) // one token per second
	l.now = clock.now

	for range 60 {
		l.Allow("client")
	}
	if ok, _ := l.Allow("client"); ok {
		t.Fatal("bucket should be empty")
	}

	clock.advance(2 * time.Second)
	if ok, _ := l.Allow("client"); !ok {
		t.Fatal("bucket should have refilled")
	}
}

func TestLimiterKeepsClientsSeparate(t *testing.T) {
	clock := newClock()
	l := New(1)
	l.now = clock.now

	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("first client rejected")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("first client should be out of tokens")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("a different client must not be affected")
	}
}

func TestAttemptLimiterLocksOutAfterMaxFailures(t *testing.T) {
	clock := newClock()
	a := NewAttemptLimiter(3, 15*time.Minute)
	a.now = clock.now

	for range 3 {
		if ok, _ := a.Allowed("1.2.3.4"); !ok {
			t.Fatal("locked out too early")
		}
		a.Fail("1.2.3.4")
	}

	ok, retryAfter := a.Allowed("1.2.3.4")
	if ok {
		t.Fatal("expected a lockout after three failures")
	}
	if retryAfter <= 0 || retryAfter > 15*time.Minute {
		t.Errorf("retryAfter = %s", retryAfter)
	}
}

func TestAttemptLimiterExpiresTheWindow(t *testing.T) {
	clock := newClock()
	a := NewAttemptLimiter(1, time.Minute)
	a.now = clock.now

	a.Fail("client")
	if ok, _ := a.Allowed("client"); ok {
		t.Fatal("expected a lockout")
	}

	clock.advance(61 * time.Second)
	if ok, _ := a.Allowed("client"); !ok {
		t.Fatal("the window should have expired")
	}
}

func TestAttemptLimiterResetClearsTheCounter(t *testing.T) {
	clock := newClock()
	a := NewAttemptLimiter(1, time.Minute)
	a.now = clock.now

	a.Fail("client")
	a.Reset("client")
	if ok, _ := a.Allowed("client"); !ok {
		t.Fatal("Reset should have cleared the lockout")
	}
}
