// Package route 提供路由策略注册：策略（鉴权模式/权限点/限流）作为路由属性随路由注册，
// Register 按固定顺序组装中间件（顺序有安全语义，不可调换）。
package route

import (
	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/rbac"
	"github.com/LoveCatdd/gat/util/resilience"
	"github.com/LoveCatdd/gat/util/sign"
	"github.com/LoveCatdd/gat/web/auth"
	"github.com/LoveCatdd/gat/web/core"
)

// AuthMode 路由级鉴权模式（四档）。
type AuthMode string

const (
	ModePublic    AuthMode = "public"     // 白名单：免鉴权
	ModeToken     AuthMode = "token"      // JWT 验签
	ModeSign      AuthMode = "sign"       // API 签名
	ModeTokenSign AuthMode = "token+sign" // 高危：签名 + 令牌叠加
)

// Meta 路由策略元数据（路由表的一行）。
type Meta struct {
	Method    string
	Path      string
	AuthMode  AuthMode
	Perm      string   // 功能权限点（空=不检）
	Perms     []string // 功能权限点集合（AND：全部满足；空=不参与判定）
	PermsOR   []string // 功能权限点集合（OR：任一满足；空=不参与判定）
	RateRate  float64  // 该路由限流（req/s，0=不限）
	RateBurst int
}

// Deps 组装所需组件（由 main 注入）。
type Deps struct {
	Sign  *sign.Config
	Auth  *auth.Config
	Perms rbac.PermStore
	Limit *resilience.Limiter // 共享限流器（维度键按路由×主体区分）
}

// Register 注册一条路由并按固定顺序挂载策略中间件：
// 验签（sign）→ 认证（token）→ 权限（PEP/PEPs）→ 限流（认证后，防冒名刷量）→ handler 链。
func Register(r *gin.Engine, m Meta, d Deps, hs ...gin.HandlerFunc) {
	mids := make([]gin.HandlerFunc, 0, 4+len(hs))
	if m.AuthMode == ModeSign || m.AuthMode == ModeTokenSign {
		mids = append(mids, sign.Middleware(*d.Sign))
	}
	if m.AuthMode == ModeToken || m.AuthMode == ModeTokenSign {
		mids = append(mids, auth.Middleware(*d.Auth))
	}
	if len(m.Perms) > 0 || len(m.PermsOR) > 0 {
		and := make([]string, 0, 1+len(m.Perms))
		if m.Perm != "" {
			and = append(and, m.Perm)
		}
		and = append(and, m.Perms...)
		mids = append(mids, rbac.PEPs(d.Perms, and, m.PermsOR))
	} else if m.Perm != "" {
		mids = append(mids, rbac.PEP(d.Perms, m.Perm))
	}
	if m.RateRate > 0 {
		lim := resilience.NewLimiter(m.RateRate, m.RateBurst)
		mids = append(mids, resilience.RateLimit(lim, "route:"+m.Path, func(c *gin.Context) string {
			return subjectKey(c) // 路由×主体（认证后防冒名刷量）
		}))
	}
	r.Handle(m.Method, m.Path, append(mids, hs...)...)
}

func subjectKey(c *gin.Context) string {
	if a := core.ActorFrom(c); a != nil {
		return a.Sub
	}
	return c.ClientIP()
}
