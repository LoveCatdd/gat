// Package gat：核心装配——固定顺序请求管道 + 核心路由；业务/演示路由经 RoutesFunc 注入。
// 脚手架核心代码，不含任何业务或演示逻辑。
package gat

import (
	"log/slog"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/plugin"
	"github.com/LoveCatdd/gat/util/idempotency"
	"github.com/LoveCatdd/gat/util/mask"
	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/util/rbac"
	"github.com/LoveCatdd/gat/util/resilience"
	"github.com/LoveCatdd/gat/util/sign"
	"github.com/LoveCatdd/gat/util/snapshot"
	"github.com/LoveCatdd/gat/web/auth"
	"github.com/LoveCatdd/gat/web/core"
	"github.com/LoveCatdd/gat/web/userctx"
)

// Deps 核心装配件：封装单元的依赖注入（main/测试构造）。
type Deps struct {
	Logger  *slog.Logger
	Sign    sign.Config
	Auth    auth.Config
	Perms   rbac.PermStore
	PDP     rbac.PDP
	Mask    mask.Store
	Sealer  *mask.Sealer
	Idem    idempotency.Store
	Plugins *plugin.Registry // 接入入口插件（MCP 等，自由挂载/摘除）
	Snap    *snapshot.Logger // 流量快照（排障层 B+A；nil=关）
	Debug   bool             // 调试形态（GAT_ENV=debug）：gin debug 模式；配套审计默认关/日志默认 debug
}

// RoutesFunc 业务路由注册函数：核心不含业务，演示/业务路由由此注入（可为 nil）。
type RoutesFunc func(r *gin.Engine, d Deps)

// New 构建 gin 引擎：固定顺序管道（顺序有安全语义，不可调换）→ 核心路由 → 注入的业务路由 → 404 → 插件挂载。
// 管道：trace → recover → userWebCtx 预处理 → access log/指标 → 流量快照 → body 缓存 → 粗限流（认证前防洪水）
// → 路由策略（sign → token → PEP → 细限流）→ handler（校验/幂等/ABAC）。
func New(d Deps, routes RoutesFunc) *gin.Engine {
	if d.Debug {
		gin.SetMode(gin.DebugMode) // 调试形态：gin 调试输出
	} else {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()

	// ① trace 注入（全链串证）
	r.Use(observe.Trace())
	// ② panic 恢复（统一 500 + 审计 + 日志）
	r.Use(core.Recover(func(c *gin.Context, rec any) {
		d.Logger.Error("panic", "trace_id", core.TraceID(c), "panic", rec)
		observe.Event(c, "PANIC", c.Request.URL.Path, "fail")
	}))
	// ③ 用户信息上下文（userWebCtx）预处理器：默认存入，业务无需判存在
	r.Use(userctx.PreHandler())
	// ④ access log + 指标（转发管道一次埋齐）
	r.Use(observe.AccessLog(d.Logger))
	r.Use(observe.Metrics())
	// ⑤ 原始 body 一次读取缓存（验签/校验/绑定共享同一份字节）
	r.Use(core.CacheBody(1 << 20))
	// ⑥ 流量快照（排障层 B+A：采样记录 + 错误必采，7 天滚动；审计与快照分层）
	if d.Snap != nil {
		r.Use(d.Snap.Middleware())
	}
	// ⑦ 粗限流：全局限流（认证前，防未认证洪水）
	globalLimiter := resilience.NewLimiter(50, 100)
	r.Use(resilience.RateLimit(globalLimiter, "global", func(c *gin.Context) string { return c.ClientIP() }))

	// ⑧ 核心路由
	r.GET("/ping", handlePing)
	r.GET("/metrics", observe.MetricsHandler())

	// ⑨ 业务/演示路由（持有方注入）
	if routes != nil {
		routes(r, d)
	}

	// ⑧ 未命中路由：404 也记访问日志（防探测攻击看不见）
	r.NoRoute(func(c *gin.Context) {
		observe.Event(c, "ROUTE_MISS", c.Request.URL.Path, "reject")
		core.Fail(c, 404, "接口不存在")
	})

	// ⑨ 接入入口插件挂载（MCP 等；插件化=入口自由度）
	if d.Plugins != nil {
		if err := d.Plugins.MountAll(r); err != nil {
			panic(err)
		}
	}

	return r
}

// handlePing 健康检查（核心路由）。
func handlePing(c *gin.Context) {
	core.OK(c, gin.H{"message": "ping"})
}
