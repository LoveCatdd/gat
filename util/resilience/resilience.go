// Package resilience：流量治理——限流（令牌桶）、熔断（三态机）、超时/重试策略。
// 限流命中返回 429 + Retry-After；限流在认证后执行（防冒名刷量），全局限流在认证前（防洪水）。
// 网关超时 < 上游超时（防倒挂）；重试只对幂等请求、≤2 次、指数退避。
package resilience

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// ---------------------------------------------------------------------------
// 令牌桶限流（单机=进程内计数，升级位=Redis Lua 分布式计数）
// ---------------------------------------------------------------------------

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter 多维限流器：按 key（路由|租户|接口）独立令牌桶。
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // 每秒补充令牌数
	burst   float64 // 桶容量
	buckets map[string]*bucket
}

// NewLimiter rate=每秒请求数，burst=突发容量（令牌桶允许多突）。
func NewLimiter(rate float64, burst int) *Limiter {
	return &Limiter{rate: rate, burst: float64(burst), buckets: map[string]*bucket{}}
}

// Allow 取令牌（原子）。
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// RateLimit 限流中间件：keyFn 维度键（路由×租户×接口），拒绝 429 + Retry-After + 审计 + 指标。
func RateLimit(l *Limiter, dim string, keyFn func(c *gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !l.Allow(keyFn(c)) {
			observe.MetricRateLimitHits.WithLabelValues(dim).Inc()
			observe.Event(c, "RATE_LIMIT_HIT", dim, "reject")
			c.Header("Retry-After", strconv.Itoa(1))
			core.Fail(c, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
			return
		}
		c.Next()
	}
}

// ---------------------------------------------------------------------------
// 熔断三态机：closed → open → half-open
// ---------------------------------------------------------------------------

// BreakerState 熔断状态。
type BreakerState int

const (
	StateClosed   BreakerState = iota // 正常放行
	StateOpen                         // 快速失败
	StateHalfOpen                     // 探活：放一个请求试探
)

// Breaker 按上游/接口维度的熔断器。
type Breaker struct {
	mu           sync.Mutex
	threshold    int           // 连续失败阈值
	openFor      time.Duration // open 持续时长
	failures     int
	state        BreakerState
	openedAt     time.Time
	halfInFlight bool
}

// NewBreaker 连续失败 threshold 次进入 open，openFor 后转 half-open。
func NewBreaker(threshold int, openFor time.Duration) *Breaker {
	return &Breaker{threshold: threshold, openFor: openFor}
}

// Allow 当前是否放行。
func (b *Breaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case StateClosed:
		return true
	case StateOpen:
		if time.Since(b.openedAt) >= b.openFor {
			b.state = StateHalfOpen
			b.halfInFlight = true
			return true
		}
		return false
	default: // half-open：只放一个试探请求
		if b.halfInFlight {
			return false
		}
		b.halfInFlight = true
		return true
	}
}

// Report 上报调用结果（失败计数，成功复位）。
func (b *Breaker) Report(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		b.failures = 0
		b.state = StateClosed
		b.halfInFlight = false
		return
	}
	b.failures++
	b.halfInFlight = false
	if b.state == StateHalfOpen || b.failures >= b.threshold {
		b.state = StateOpen
		b.openedAt = time.Now()
		b.failures = 0
	}
}

// State 当前状态（监控用）。
func (b *Breaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// ---------------------------------------------------------------------------
// 超时 / 重试策略
// ---------------------------------------------------------------------------

// Policy 出站调用策略（网关超时 < 上游超时；重试仅幂等 + 指数退避 + 换实例）。
type Policy struct {
	Timeout     time.Duration
	Retries     int           // 总次数 ≤ 2
	BaseBackoff time.Duration // 指数退避基数
	Idempotent  bool          // 只有幂等请求允许重试
}

// Retryable 是否允许重试：非幂等直接否；幂等看剩余次数。
func (p Policy) Retryable(attempt int) bool {
	return p.Idempotent && attempt < p.Retries
}

// Backoff 第 attempt 次重试的退避时长（指数 + 抖动在调用方加）。
func (p Policy) Backoff(attempt int) time.Duration {
	return p.BaseBackoff * time.Duration(1<<attempt)
}
