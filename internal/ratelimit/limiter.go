// Package ratelimit limits how many requests each client may send, with one token bucket per client.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Limiter allows a burst of up to perMinute requests per key, refilled evenly over a minute.
type Limiter struct {
	mutex           sync.Mutex
	capacity        float64
	refillPerSecond float64
	buckets         map[string]*bucket
	now             func() time.Time
}

type bucket struct {
	tokens    float64
	updatedAt time.Time
}

// New returns a limiter allowing perMinute requests per key. now is time.Now in production.
func New(perMinute int, now func() time.Time) *Limiter {
	return &Limiter{
		capacity:        float64(perMinute),
		refillPerSecond: float64(perMinute) / 60,
		buckets:         map[string]*bucket{},
		now:             now,
	}
}

// Allow spends one request for key. When the key has none left, it returns false and how
// long to wait before the next request is allowed.
func (limiter *Limiter) Allow(key string) (bool, time.Duration) {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()

	now := limiter.now()
	current, found := limiter.buckets[key]
	if !found {
		current = &bucket{tokens: limiter.capacity, updatedAt: now}
		limiter.buckets[key] = current
	}
	limiter.refill(current, now)

	if current.tokens >= 1 {
		current.tokens--
		return true, 0
	}
	missing := 1 - current.tokens
	return false, time.Duration(math.Ceil(missing / limiter.refillPerSecond * float64(time.Second)))
}

// Sweep forgets the buckets that are full again: a full bucket behaves exactly like a new one,
// so dropping it changes nothing but frees memory. Call it periodically.
func (limiter *Limiter) Sweep() {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()

	now := limiter.now()
	for key, current := range limiter.buckets {
		limiter.refill(current, now)
		if current.tokens >= limiter.capacity {
			delete(limiter.buckets, key)
		}
	}
}

// Size returns how many keys the limiter currently tracks.
func (limiter *Limiter) Size() int {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	return len(limiter.buckets)
}

func (limiter *Limiter) refill(current *bucket, now time.Time) {
	elapsed := now.Sub(current.updatedAt).Seconds()
	if elapsed > 0 {
		current.tokens = math.Min(limiter.capacity, current.tokens+elapsed*limiter.refillPerSecond)
		current.updatedAt = now
	}
}
