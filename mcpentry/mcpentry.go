// Package mcpentry：MCP（Model Context Protocol）接入入口插件——把 gat 的能力作为 MCP 工具
// 暴露给 AI Agent，提高组件自由度。传输双形态：
//   - Streamable HTTP：挂载 gin（默认 /mcp），可选 Bearer 保护（MCP_TOKEN）；
//   - stdio：进程级入口（GAT_MCP=stdio 时替代 HTTP 服务运行，供 Agent 宿主拉起）。
//
// 工具结果沿用统一响应体信封（code/message/data，与 core/grpccore 同构同码段）；
// code≠200 一律 IsError=true——MCP 无「HTTP 200」通道，工具失败需对 LLM 可见，细分看 code。
package mcpentry

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LoveCatdd/gat/plugin"
)

// Config MCP 入口配置。
type Config struct {
	Name     string              // MCP Implementation 名称
	Version  string              // 版本
	Path     string              // HTTP 挂载路径（默认 /mcp）
	Token    string              // 非空则要求 Authorization: Bearer <token>
	Register func(s *mcp.Server) // 业务工具注册回调（工具归入口持有方，入口只管传输与生命周期）
}

// Plugin MCP 接入入口插件。
type Plugin struct {
	cfg Config
	srv *mcp.Server
	h   *mcp.StreamableHTTPHandler
}

// New 构造 MCP 入口插件（并执行工具注册回调）。
func New(cfg Config) (*Plugin, error) {
	srv := mcp.NewServer(&mcp.Implementation{Name: cfg.Name, Version: cfg.Version}, nil)
	if cfg.Register != nil {
		cfg.Register(srv)
	}
	return &Plugin{
		cfg: cfg,
		srv: srv,
		h:   mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil),
	}, nil
}

// Name 返回插件名（实现 plugin.Plugin）。
func (p *Plugin) Name() string { return "mcp" }

// Mount 挂载 Streamable HTTP 端点到 gin（可选 Bearer 保护）。
func (p *Plugin) Mount(r *gin.Engine) error {
	path := p.cfg.Path
	if path == "" {
		path = "/mcp"
	}
	var h http.Handler = p.h
	if p.cfg.Token != "" {
		h = bearerGuard(p.cfg.Token, h)
	}
	r.Any(path, gin.WrapH(h))
	return nil
}

// RunStdio stdio 传输（进程级入口：GAT_MCP=stdio 时替代 HTTP 服务）。
func (p *Plugin) RunStdio(ctx context.Context) error {
	return p.srv.Run(ctx, &mcp.StdioTransport{})
}

func bearerGuard(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const p = "Bearer "
		h := r.Header.Get("Authorization")
		if len(h) <= len(p) || h[:len(p)] != p || h[len(p):] != token {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, `{"code":401,"message":"MCP 入口认证失败"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var _ plugin.StdioPlugin = (*Plugin)(nil)
