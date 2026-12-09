// Package core 提供管道基础：统一响应体、错误语义、请求上下文（trace_id/actor）、
// 原始 body 一次读取缓存、panic 恢复。所有上层封装单元共享这一层。
package core

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
)

// ---------------------------------------------------------------------------
// 统一响应体
// ---------------------------------------------------------------------------

// Response 统一响应体：code 与 HTTP 状态同义（401 身份 / 403 权限 / 422 幂等误用 / 429 限流）。
type Response struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// OK 统一成功返回。
func OK(c *gin.Context, data any) {
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Message: "ok", Data: data})
}

// Fail 统一失败返回（框架层语义：400 参数 / 401 身份 / 403 权限 / 422 幂等误用 / 429 限流）。
// 业务错误不用它——走 FailErr(*BizError)，500 只留给真故障。
func Fail(c *gin.Context, status int, message string) {
	c.AbortWithStatusJSON(status, Response{Code: status, Message: message})
}

// FailData 失败返回并携带结构化数据（如字段级错误聚合）。
func FailData(c *gin.Context, status int, message string, data any) {
	c.AbortWithStatusJSON(status, Response{Code: status, Message: message, Data: data})
}

// ---------------------------------------------------------------------------
// 请求上下文：trace_id / actor / 原始 body
// ---------------------------------------------------------------------------

// Actor 可信主体（认证单元产出；下游只信上下文，不信客户端自报头）。
type Actor struct {
	Sub      string `json:"sub"`       // 用户身份
	Act      string `json:"act"`       // agent/操作者身份（无则等于 Sub）
	ClientID string `json:"client_id"` // 调用方应用
}

type ctxKey string

const (
	keyTraceID ctxKey = "core.trace_id"
	keyActor   ctxKey = "core.actor"
	keyBody    ctxKey = "core.body"
)

// TraceID 取当前请求的 trace_id。
func TraceID(c *gin.Context) string {
	v, _ := c.Get(string(keyTraceID))
	s, _ := v.(string)
	return s
}

// SetTraceID 写入 trace_id（trace 中间件调用）。
func SetTraceID(c *gin.Context, id string) {
	c.Set(string(keyTraceID), id)
}

// ActorFrom 取当前可信主体；未认证返回 nil。
func ActorFrom(c *gin.Context) *Actor {
	v, _ := c.Get(string(keyActor))
	a, _ := v.(*Actor)
	return a
}

// SetActor 写入可信主体（认证中间件调用）。
func SetActor(c *gin.Context, a *Actor) {
	c.Set(string(keyActor), a)
}

// Body 取原始 body 字节（签名原文与校验对象必须同一份；任何环节禁止重序列化）。
func Body(c *gin.Context) []byte {
	v, _ := c.Get(string(keyBody))
	b, _ := v.([]byte)
	return b
}

// NewTraceID 生成 16 字节随机 trace_id。
func NewTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------------------
// body 一次读取缓存
// ---------------------------------------------------------------------------

// CacheBody 一次性读取请求体并缓存，重置 Body 供 binding 使用；
// 超过 maxBytes 直接 413。多组件（验签/校验/绑定）共享同一份原始字节。
func CacheBody(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body == nil || c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			c.Next()
			return
		}
		limited := io.LimitReader(c.Request.Body, maxBytes+1)
		b, err := io.ReadAll(limited)
		if err != nil {
			Fail(c, http.StatusBadRequest, "读取请求体失败")
			return
		}
		if int64(len(b)) > maxBytes {
			Fail(c, http.StatusRequestEntityTooLarge, fmt.Sprintf("请求体超过 %d 字节限制", maxBytes))
			return
		}
		c.Set(string(keyBody), b)
		c.Request.Body = io.NopCloser(bytes.NewReader(b))
		c.Next()
	}
}

// ---------------------------------------------------------------------------
// panic 恢复
// ---------------------------------------------------------------------------

// Recover 恢复 panic 并输出统一 500；onPanic 回调用于审计/日志（由 observe 注入，避免反向依赖）。
func Recover(onPanic func(c *gin.Context, recovered any)) gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if r := recover(); r != nil {
				// http.ErrAbortHandler 是「主动中断连接」的哨兵值，不是故障：原样再抛
				if r == http.ErrAbortHandler {
					panic(r)
				}
				if onPanic != nil {
					onPanic(c, r)
				}
				Fail(c, http.StatusInternalServerError, "服务器内部错误")
			}
		}()
		c.Next()
	}
}
