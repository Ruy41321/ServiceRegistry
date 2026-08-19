// Package ratelimit provides the two in-memory limiters the service needs: a
// token bucket for the public read API and a failure counter for the admin
// login. Both are per-client and deliberately not shared across restarts —
// this is a single-instance service and durable counters would be more
// machinery than the threat warrants.
package ratelimit

import (
	"sync"
	"time"
)

const sweepThreshold = 4096

// Limiter is a per-key token bucket.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a limiter allowing perMinute requests per key per minute, with a
// burst equal to that allowance.
func New(perMinute int) *Limiter {
	if perMinute < 1 {
		perMinute = 1
	}
	return &Limiter{
		buckets: make(map[string]*bucket),
		rate:    float64(perMinute) / 60,
		burst:   float64(perMinute),
		now:     time.Now,
	}
}

// Allow consumes one token for key. It reports whether the request may
// proceed and, when it may not, how long the caller should wait.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= sweepThreshold {
			l.sweepLocked(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}

	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}

	if b.tokens < 1 {
		wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
		return false, max(wait, time.Second)
	}
	b.tokens--
	return true, 0
}

// sweepLocked drops buckets that have refilled completely; they carry no
// information any more.
func (l *Limiter) sweepLocked(now time.Time) {
	full := time.Duration(l.burst / l.rate * float64(time.Second))
	for key, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, key)
		}
	}
}

// AttemptLimiter counts failures per key inside a sliding window and locks the
// key out once the allowance is spent. Used to blunt password guessing.
type AttemptLimiter struct {
	mu       sync.Mutex
	attempts map[string]*window
	max      int
	period   time.Duration
	now      func() time.Time
}

type window struct {
	count int
	start time.Time
}

// NewAttemptLimiter allows maxAttempts failures per key per period.
func NewAttemptLimiter(maxAttempts int, period time.Duration) *AttemptLimiter {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	return &AttemptLimiter{
		attempts: make(map[string]*window),
		max:      maxAttempts,
		period:   period,
		now:      time.Now,
	}
}

// Allowed reports whether key may attempt again, and how long it must wait if
// not. It does not record anything.
func (a *AttemptLimiter) Allowed(key string) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()

	w, ok := a.attempts[key]
	if !ok {
		return true, 0
	}
	now := a.now()
	if now.Sub(w.start) >= a.period {
		delete(a.attempts, key)
		return true, 0
	}
	if w.count >= a.max {
		return false, a.period - now.Sub(w.start)
	}
	return true, 0
}

// Fail records a failed attempt for key.
func (a *AttemptLimiter) Fail(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	w, ok := a.attempts[key]
	if !ok || now.Sub(w.start) >= a.period {
		if len(a.attempts) >= sweepThreshold {
			a.sweepLocked(now)
		}
		a.attempts[key] = &window{count: 1, start: now}
		return
	}
	w.count++
}

// Reset clears the counter for key, called after a successful login.
func (a *AttemptLimiter) Reset(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.attempts, key)
}

func (a *AttemptLimiter) sweepLocked(now time.Time) {
	for key, w := range a.attempts {
		if now.Sub(w.start) >= a.period {
			delete(a.attempts, key)
		}
	}
}
