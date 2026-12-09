// Package sign：API 签名与防重放。证明「请求是你发的、没被改过、没被重发」。
// 规范化签名串（Canonical String）成败在此：双端必须同一拼接规则；
// 签名原文 = core 缓存的原始 body 字节（与校验对象同一份，禁止重序列化）。
// 防重放双保险：时间窗 + nonce 一次性登记，缺一不可。比对必须常量时间。
package sign

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// 请求签名头。
const (
	HeaderAccessKey = "X-Access-Key"
	HeaderTimestamp = "X-Timestamp"
	HeaderNonce     = "X-Nonce"
	HeaderSignature = "X-Signature"
)

// Canonical 规范化签名串：method + path + 排序规范化 query + ts + nonce + sha256(body)。
// query 走 url.Values 编码（键排序、RFC 3986 转义）保证双端一致。
func Canonical(method, path, rawQuery, ts, nonce string, body []byte) string {
	q := rawQuery
	if vs, err := url.ParseQuery(rawQuery); err == nil {
		q = vs.Encode()
	}
	sum := sha256.Sum256(body)
	return strings.Join([]string{method, path, q, ts, nonce, hex.EncodeToString(sum[:])}, "\n")
}

// Sign HMAC-SHA256 签名（hex）。
func Sign(secret []byte, canonical string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify 常量时间比对验签，绝不用 ==（防时序侧信道）。
func Verify(secret []byte, canonical, sigHex string) bool {
	want, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	got := Sign(secret, canonical)
	g, _ := hex.DecodeString(got)
	return subtle.ConstantTimeCompare(want, g) == 1
}

// ---------------------------------------------------------------------------
// nonce 一次性登记
// ---------------------------------------------------------------------------

// NonceStore 防重放 nonce 存储接口：由业务注入真实现（如 Redis SETNX+TTL）；核心不含模拟实现（内存替身仅在 test 包）。
type NonceStore interface {
	SetNX(key string, ttl time.Duration) bool
}

// ---------------------------------------------------------------------------
// 验签中间件
// ---------------------------------------------------------------------------

// Config 验签配置。
type Config struct {
	Keys   map[string]string // accessKey → secret（生产走 KMS/配置中心，不进代码库）
	Window time.Duration     // 时间窗（常见 ±300s）
	Nonces NonceStore
}

// Middleware API 签名验签 + 防重放（token+sign 高危路由在认证前执行）。
// 失败统一 401 + 安全审计事件 + 验签失败计数。
func Middleware(cfg Config) gin.HandlerFunc {
	if cfg.Nonces == nil {
		panic("sign: NonceStore 未注入（核心不含模拟实现，业务须注入真实现）")
	}
	return func(c *gin.Context) {
		ak := c.GetHeader(HeaderAccessKey)
		ts := c.GetHeader(HeaderTimestamp)
		nonce := c.GetHeader(HeaderNonce)
		sig := c.GetHeader(HeaderSignature)

		secret, ok := cfg.Keys[ak]
		if !ok || ak == "" {
			deny(c, "SIGN_UNKNOWN_AK", "未知访问密钥")
			return
		}
		// 时间窗（±window）
		tsUnix, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			deny(c, "SIGN_TS_INVALID", "时间戳非法")
			return
		}
		skew := time.Since(time.Unix(tsUnix, 0))
		if skew < 0 {
			skew = -skew
		}
		if skew > cfg.Window {
			deny(c, "SIGN_TS_EXPIRED", "请求超出时间窗")
			return
		}
		// nonce 一次性登记（SETNX 语义）
		if !cfg.Nonces.SetNX(ak+":"+nonce, 2*cfg.Window) {
			deny(c, "SIGN_REPLAY", "nonce 重复（重放攻击）")
			return
		}
		// 验签（原始 body 字节）
		canon := Canonical(c.Request.Method, c.Request.URL.Path, c.Request.URL.RawQuery, ts, nonce, core.Body(c))
		if !Verify([]byte(secret), canon, sig) {
			deny(c, "SIGN_MISMATCH", "验签失败")
			return
		}
		c.Next()
	}
}

func deny(c *gin.Context, kind, msg string) {
	observe.MetricAuthDenies.WithLabelValues("sign").Inc()
	observe.Event(c, kind, c.Request.URL.Path, "reject")
	core.Fail(c, http.StatusUnauthorized, msg)
}

// BuildHeaders 客户端签名辅助（测试与调用方共用同一拼接规则）。
func BuildHeaders(accessKey, secret, method, path, rawQuery string, body []byte, now time.Time) map[string]string {
	ts := strconv.FormatInt(now.Unix(), 10)
	nonce := core.NewTraceID()
	canon := Canonical(method, path, rawQuery, ts, nonce, body)
	return map[string]string{
		HeaderAccessKey: accessKey,
		HeaderTimestamp: ts,
		HeaderNonce:     nonce,
		HeaderSignature: Sign([]byte(secret), canon),
	}
}
