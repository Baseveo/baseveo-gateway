package ratelimit_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
)

type testClock struct {
	current time.Time
}

func (clock *testClock) Now() time.Time { return clock.current }

func newLimiter(perMinute int) (*ratelimit.Limiter, *testClock) {
	clock := &testClock{current: time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)}
	return ratelimit.New(perMinute, clock.Now), clock
}

func spend(limiter *ratelimit.Limiter, key string, times int) {
	for range times {
		limiter.Allow(key)
	}
}

func TestAllowsABurstUpToTheLimit(t *testing.T) {
	limiter, _ := newLimiter(3)
	spend(limiter, "client", 2)

	allowed, retryAfter := limiter.Allow("client")

	assert.True(t, allowed)
	assert.Zero(t, retryAfter)
}

func TestRejectsTheRequestOverTheLimitAndSaysWhenToRetry(t *testing.T) {
	limiter, _ := newLimiter(3)
	spend(limiter, "client", 3)

	allowed, retryAfter := limiter.Allow("client")

	assert.False(t, allowed)
	assert.Equal(t, 20*time.Second, retryAfter)
}

func TestRefillsOverTime(t *testing.T) {
	limiter, clock := newLimiter(3)
	spend(limiter, "client", 3)
	clock.current = clock.current.Add(20 * time.Second)

	allowed, _ := limiter.Allow("client")

	assert.True(t, allowed)
}

func TestLimitsEachClientSeparately(t *testing.T) {
	limiter, _ := newLimiter(3)
	spend(limiter, "noisy client", 3)

	allowed, _ := limiter.Allow("quiet client")

	assert.True(t, allowed)
}

func TestSweepForgetsOnlyClientsWhoseBucketIsFullAgain(t *testing.T) {
	limiter, clock := newLimiter(60)
	spend(limiter, "quiet client", 1)
	clock.current = clock.current.Add(time.Second)
	spend(limiter, "busy client", 30)

	limiter.Sweep()

	assert.Equal(t, 1, limiter.Size())
}
