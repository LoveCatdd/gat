// Package auth：认证（AuthN）——回答「你是谁」，产出全管道唯一可信 actor。
// JWT 本地验签 = 验签 + iss/aud/exp/alg 全查（alg 锁白名单，拒绝 none/算法混淆）；
// 可信身份头注入：入站剥离外部伪造同名头，验签后写入 X-Actor-*（下游只信头，不信客户端自报）。
// opaque 路线（强撤销）与 BFF 会话为可选形态，接口留在 TokenStore。
package auth

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
	"github.com/LoveCatdd/gat/web/userctx"
)

// 可信身份头（网关注入，下游只信网关头）。
const (
	HeaderActorSub = "X-Actor-Sub"
	HeaderActorAct = "X-Actor-Act"
	HeaderClientID = "X-Actor-Client-Id"
)

// Config 认证配置。
type Config struct {
	Issuer   string
	Audience string
	Secret   []byte // HS256 共享密钥（生产换 RSA/JWKS：升级位）
}

// Claims JWT 声明：sub/act/client_id + 注册声明（iss/aud/exp）。
type Claims struct {
	Act      string `json:"act,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	jwt.RegisteredClaims
}

// ---------------------------------------------------------------------------
// JWT 本地验签中间件
// ---------------------------------------------------------------------------

// Middleware JWT 本地验签（分布式/微服务默认形态）。
// 先剥离入站伪造身份头，验签通过后注入可信身份头并写入上下文。
func Middleware(cfg Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		// 入站剥离：外部伪造的同名头一律不可信
		c.Request.Header.Del(HeaderActorSub)
		c.Request.Header.Del(HeaderActorAct)
		c.Request.Header.Del(HeaderClientID)

		token, ok := bearer(c.GetHeader("Authorization"))
		if !ok {
			deny(c, "AUTH_NO_TOKEN", "缺少令牌")
			return
		}
		claims := &Claims{}
		parsed, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
			return cfg.Secret, nil
		}, jwt.WithValidMethods([]string{"HS256"}), // alg 锁白名单：拒绝 none 与 RS/HS 混淆
			jwt.WithIssuer(cfg.Issuer), jwt.WithAudience(cfg.Audience))
		if err != nil || !parsed.Valid {
			deny(c, "AUTH_TOKEN_INVALID", "令牌校验失败")
			return
		}
		actor := &core.Actor{Sub: claims.Subject, Act: claims.Act, ClientID: claims.ClientID}
		if actor.Act == "" {
			actor.Act = actor.Sub
		}
		userctx.BindActor(c, actor)
		// 可信身份头注入（供日志/下游读取）
		c.Request.Header.Set(HeaderActorSub, actor.Sub)
		c.Request.Header.Set(HeaderActorAct, actor.Act)
		if actor.ClientID != "" {
			c.Request.Header.Set(HeaderClientID, actor.ClientID)
		}
		c.Next()
	}
}

// IssueToken 签发令牌（服务端能力；测试与内部工具使用，浏览器永远拿不到）。
func IssueToken(cfg Config, actor core.Actor, ttl time.Duration) (string, error) {
	now := time.Now()
	act := actor.Act
	if act == "" {
		act = actor.Sub
	}
	claims := &Claims{
		Act:      act,
		ClientID: actor.ClientID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   actor.Sub,
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(cfg.Secret)
}

// ---------------------------------------------------------------------------
// opaque 令牌（可选形态：强撤销 + 单机简单）
// ---------------------------------------------------------------------------

// TokenStore opaque 令牌存储接口（升级位：Redis/introspection 缓存）。
type TokenStore interface {
	Get(token string) (*core.Actor, bool)
}

// OpaqueMiddleware 不透明令牌校验（本地表形态）。
func OpaqueMiddleware(store TokenStore) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Header.Del(HeaderActorSub)
		c.Request.Header.Del(HeaderActorAct)
		c.Request.Header.Del(HeaderClientID)
		token, ok := bearer(c.GetHeader("Authorization"))
		if !ok {
			deny(c, "AUTH_NO_TOKEN", "缺少令牌")
			return
		}
		actor, found := store.Get(token)
		if !found {
			deny(c, "AUTH_TOKEN_INVALID", "令牌校验失败")
			return
		}
		userctx.BindActor(c, actor)
		c.Request.Header.Set(HeaderActorSub, actor.Sub)
		c.Request.Header.Set(HeaderActorAct, actor.Act)
		c.Next()
	}
}

func bearer(h string) (string, bool) {
	const p = "Bearer "
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", false
	}
	return strings.TrimSpace(h[len(p):]), true
}

func deny(c *gin.Context, kind, msg string) {
	observe.MetricAuthDenies.WithLabelValues("auth").Inc()
	observe.Event(c, kind, c.Request.URL.Path, "reject")
	c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
	core.Fail(c, http.StatusUnauthorized, msg) // 401=身份问题（403 是权限问题，语义分开）
}
