package observe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/LoveCatdd/gat/web/core"
)

// ---------------------------------------------------------------------------
// 指标
// ---------------------------------------------------------------------------

var (
	MetricRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gat_requests_total", Help: "请求总数（按路由/状态）",
	}, []string{"route", "method", "status"})

	MetricLatency = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "gat_request_duration_seconds",
		Help:    "请求延迟",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5},
	}, []string{"route"})

	MetricRateLimitHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gat_rate_limit_hits_total", Help: "限流命中次数",
	}, []string{"dim"})

	MetricAuthDenies = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gat_auth_denies_total", Help: "鉴权/验签拒绝次数",
	}, []string{"kind"})

	MetricValidationRejects = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "gat_validation_rejects_total", Help: "校验拒绝次数（突增=攻击探测或客户端事故）",
	})
)

func init() {
	prometheus.MustRegister(MetricRequests, MetricLatency, MetricRateLimitHits, MetricAuthDenies, MetricValidationRejects)
}

// MetricsHandler /metrics 指标暴露端点。
func MetricsHandler() gin.HandlerFunc {
	h := promhttp.Handler()
	return func(c *gin.Context) {
		h.ServeHTTP(c.Writer, c.Request)
	}
}

// Metrics 请求指标埋点（转发管道一次埋齐）。
func Metrics() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		MetricRequests.WithLabelValues(route, c.Request.Method, http.StatusText(c.Writer.Status())).Inc()
		MetricLatency.WithLabelValues(route).Observe(time.Since(start).Seconds())
	}
}

// ---------------------------------------------------------------------------
// trace 注入
// ---------------------------------------------------------------------------

const traceHeader = "X-Trace-Id"

// Trace 透传合法 trace_id 或生成新的；响应回写同头，全链可串证。
func Trace() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := sanitizeTraceID(c.GetHeader(traceHeader))
		if id == "" {
			id = core.NewTraceID()
		}
		core.SetTraceID(c, id)
		c.Writer.Header().Set(traceHeader, id)
		c.Next()
	}
}

func sanitizeTraceID(s string) string {
	if len(s) < 8 || len(s) > 64 {
		return ""
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return ""
		}
	}
	return s
}

// ---------------------------------------------------------------------------
// access log（普通日志管道：可采样、可过期；产生侧脱敏——不打 query 原文与 body）
// ---------------------------------------------------------------------------

// AccessLog 结构化访问日志：ts/trace_id/actor/method/route/status/latency/result/source_ip。
func AccessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		actor := "-"
		if a := core.ActorFrom(c); a != nil {
			actor = a.Sub
			if a.Act != "" && a.Act != a.Sub {
				actor = a.Sub + "/" + a.Act
			}
		}
		result := "ok"
		if c.Writer.Status() >= 400 || core.IsBizReject(c) {
			result = "fail"
		}
		// 日志分级（真实场景）：5xx=Error（真故障）、4xx/业务拒绝=Warn（安全与配额信号）、其余=Info
		lvl := slog.LevelInfo
		switch st := c.Writer.Status(); {
		case st >= 500:
			lvl = slog.LevelError
		case st >= 400 || core.IsBizReject(c):
			lvl = slog.LevelWarn
		}
		logger.Log(context.Background(), lvl, "access",
			"trace_id", core.TraceID(c),
			"actor", actor,
			"method", c.Request.Method,
			"route", c.FullPath(),
			"path", c.Request.URL.Path, // 只记 path，query 可能含敏感参数（产生侧脱敏）
			"status", c.Writer.Status(),
			"latency_ms", time.Since(start).Milliseconds(),
			"result", result,
			"source_ip", c.ClientIP(),
			"ua_hash", uaHash(c.GetHeader("User-Agent")),
		)
	}
}

func uaHash(ua string) string {
	if ua == "" {
		return "-"
	}
	h := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(h[:8])
}
