// Package idempotency：写接口默认幂等。主模式=幂等表 + 唯一索引裁决并发（不先查后插）。
// 语义：同键同参已完成 → 返回首次结果（不报错）；同键异参 → 422；处理中 → 202；
// 失败 → 删记录允许重试。幂等键与防重放 nonce 同源异用：基础设施共用，表与语义分开。
package idempotency

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// State 幂等裁决结果。
type State int

const (
	Claimed       State = iota // 首次，已占位（DOING），执行业务
	DuplicateDone              // 同键同参已完成，回放首次结果
	ParamMismatch              // 同键不同参数，误用
	InProgress                 // 同键处理中
)

// Record 幂等记录（键/参数哈希/状态/结果）。
type Record struct {
	Key        string
	ParamHash  string
	Status     string // DOING / DONE
	RespStatus int
	RespBody   []byte
}

// Store 幂等存储接口：单机=内存/DB 表（唯一索引），升级位=Redis+DB 兜底。
type Store interface {
	Begin(key, paramHash string) (State, *Record)
	Complete(key string, status int, body []byte)
	Fail(key string)
}

// 存储实现由业务注入（真实业务接 DB 幂等表：唯一索引裁决，禁止先查后插）；
// 核心不含模拟实现（内存替身仅在 test 包）。

// ---------------------------------------------------------------------------
// 中间件
// ---------------------------------------------------------------------------

// HeaderKey 幂等键头（Idempotency-Key 惯例）。
const HeaderKey = "Idempotency-Key"

// Middleware 写接口幂等中间件（POST/PUT/PATCH/DELETE）：
// 幂等键 + 参数哈希占位 → 执行 → 成功存结果 / 失败删记录；重复请求回放首次结果。
func Middleware(s Store) gin.HandlerFunc {
	if s == nil {
		panic("idempotency: Store 未注入（核心不含模拟实现，业务须注入真实现）")
	}
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			c.Next()
			return
		}
		key := c.GetHeader(HeaderKey)
		if key == "" {
			core.Fail(c, http.StatusBadRequest, "写接口必须携带 Idempotency-Key")
			return
		}
		ph := paramHash(c)
		state, rec := s.Begin(key, ph)
		switch state {
		case ParamMismatch:
			observe.Event(c, "IDEMPOTENCY_MISMATCH", key, "reject")
			core.Fail(c, http.StatusUnprocessableEntity, "同一 Idempotency-Key 对应了不同请求参数")
			return
		case InProgress:
			c.Header("Retry-After", "1")
			core.Fail(c, http.StatusAccepted, "同键请求处理中，请稍后重试")
			return
		case DuplicateDone:
			c.Header("Idempotent-Replay", "true")
			c.Data(rec.RespStatus, "application/json", rec.RespBody)
			c.Abort()
			return
		}
		// Claimed：缓冲响应，成功落结果、失败删记录
		w := &capture{ResponseWriter: c.Writer}
		c.Writer = w
		c.Next()
		// 成功 = 2xx 且非业务码拒绝（业务拒绝 HTTP 200 也算失败：删记录允许重试，
		// 否则库存不足等可恢复错误会被回放成永久失败）
		if c.Writer.Status() >= 200 && c.Writer.Status() < 300 && !core.IsBizReject(c) {
			s.Complete(key, w.status, w.buf)
		} else {
			s.Fail(key)
		}
	}
}

func paramHash(c *gin.Context) string {
	h := sha256.New()
	h.Write([]byte(c.Request.Method))
	h.Write([]byte(c.Request.URL.Path))
	h.Write(core.Body(c))
	return hex.EncodeToString(h.Sum(nil))
}

// capture 缓冲响应写入，用于存储幂等结果。
type capture struct {
	gin.ResponseWriter
	buf    []byte
	status int
}

func (w *capture) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *capture) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.buf = append(w.buf, b...)
	return w.ResponseWriter.Write(b)
}
