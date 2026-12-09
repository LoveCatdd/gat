# gat

[![Go Reference](https://pkg.go.dev/badge/github.com/LoveCatdd/gat.svg)](https://pkg.go.dev/github.com/LoveCatdd/gat)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

基于 [gin](https://github.com/gin-gonic/gin) 的企业级 Go Web 核心库：统一响应与业务状态码、参数校验、审计哈希链、流量快照、脱敏与影子列、API 签名防重放、JWT 认证、RBAC + Cedar ABAC、幂等、限流熔断、MCP 接入入口。

> **状态**：`v0.1.0-beta.1` 测试版，API 可能变动。

## 安装

```bash
go get github.com/LoveCatdd/gat@v0.1.0-beta.1
```

## 快速上手

```go
package main

import (
	"log/slog"
	"os"

	"github.com/gin-gonic/gin"

	gat "github.com/LoveCatdd/gat"
	"github.com/LoveCatdd/gat/web/core"
)

func main() {
	d := gat.Deps{
		Logger: slog.New(slog.NewJSONHandler(os.Stdout, nil)),
		// Sign / Auth / Perms / PDP / Mask / Sealer / Idem / Snap：按需注入真实现（接口化）
	}
	router := gat.New(d, func(r *gin.Engine, d gat.Deps) {
		r.GET("/hello", func(c *gin.Context) {
			core.OK(c, gin.H{"message": "hello"})
		})
	})
	_ = router.Run(":8080")
}
```

业务错误统一出口（业务码 ≠ 真故障）：

```go
core.FailErr(c, bizcode.NewBizError(6001, "库存不足")) // HTTP 200 + code 6001
core.FailErr(c, err)                                  // 非 BizError → 500 真故障（不泄漏内部细节）
```

## 脚手架（gatnew）

```bash
go install github.com/LoveCatdd/gat/cmd/gatnew@latest

gatnew myapp                                      # 生成 myapp/，默认依赖 gat@latest
gatnew myapp -module github.com/me/myapp          # 自定义 module 路径
gatnew myapp -version v0.1.0-beta.2               # 指定 gat 版本
```

生成可直接运行的 Go 项目（`go.mod` + 装配模板 + `/hello` 路由 + README/.gitignore），生成时完成依赖解析（`go get gat@<version>`）与构建校验（`go build ./...`），`go run .` 即用（默认 :8080，`PORT` 可覆盖）。

## 包结构

| 包 | 职责 |
|---|---|
| `gat`（根） | 装配：`Deps` / `New` / `RoutesFunc`——固定安全顺序请求管道 |
| `web/core` | 统一响应体、业务错误出口、请求上下文、body 一次缓存 |
| `web/userctx` | 用户信息上下文（结构体继承自定义 + 请求内协程安全） |
| `web/auth` | JWT 本地验签（alg 锁白名单）+ 可信身份头 |
| `web/bizcode` | 业务状态码字典 + `BizError`（跨传输共用语义） |
| `web/route` | 路由策略表：鉴权模式 / 权限点 / 限流跟路由走 |
| `util/validate` | 归一化 → 声明式 → 跨字段 → 错误聚合（防 Mass Assignment） |
| `util/observe` | 访问日志分级 / 审计哈希链 / Prometheus 指标 / trace |
| `util/snapshot` | 流量快照：采样 + 错误必采，滚动留存（排障复现层） |
| `util/idempotency` | 写接口幂等（唯一索引裁决：回放 / 422 / 202 语义） |
| `util/mask` | 脱敏 + 影子列（脱敏后可查）+ 回显审计 |
| `util/sign` | API 签名（canonical string）+ 时间窗 / nonce 防重放 |
| `util/rbac` | PEP 权限点 + 数据范围 SQL 下沉 + Cedar ABAC |
| `util/resilience` | 令牌桶限流 / 熔断三态机 / 超时重试策略 |
| `grpccore` | 统一响应体 `Reply`（跨传输，零传输依赖） |
| `plugin` / `mcpentry` | 接入入口插件接口 / MCP 入口（HTTP `/mcp` + stdio） |

## 核心约定

- **业务状态码**：`code` 承载业务码（6000+ 段），**500 只留真故障**；业务拒绝 = HTTP 200 + code（gRPC/MCP 同构）——前端按 code 分支即可识别「正确的 500」。
- **管道顺序有安全语义**（`gat.New` 固定装配）：trace → recover → userCtx 预处理 → 日志/指标 → body 缓存 → 粗限流 → 验签 → 认证 → 权限 → 细限流 → handler。
- **审计与快照分层**：审计 = 五要素 + 哈希链（合规、全量）；流量快照 = query/请求体/响应体（排障、短期滚动）。
- **存储接口化**：`Store`/`NonceStore`/`PermStore`/`PDP` 只留接口，真实现（DB/Redis）由业务注入，核心零模拟。

## License

[MIT](LICENSE) © 2026 LoveCatdd
