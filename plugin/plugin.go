// Package plugin：接入入口插件化。HTTP / MCP（stdio+Streamable HTTP）/ 未来 gRPC 等入口
// 实现统一挂载生命周期，由 main 按配置自由挂载/摘除——入口与核心解耦，提高组件自由度。
package plugin

import (
	"context"
	"fmt"

	"github.com/gin-gonic/gin"
)

// Plugin 接入入口插件：有 HTTP 面的入口实现 Mount，由注册表统一装配。
type Plugin interface {
	Name() string
	Mount(r *gin.Engine) error
}

// StdioPlugin 进程级入口插件（如 MCP stdio 传输）：可脱离 HTTP 服务进程形态独立运行。
type StdioPlugin interface {
	Plugin
	RunStdio(ctx context.Context) error
}

// Registry 插件注册表。
type Registry struct {
	plugins []Plugin
}

// Register 注册一个入口插件。
func (r *Registry) Register(p Plugin) {
	r.plugins = append(r.plugins, p)
}

// MountAll 把全部插件挂载到 gin 引擎（任一失败即报错）。
func (r *Registry) MountAll(e *gin.Engine) error {
	for _, p := range r.plugins {
		if err := p.Mount(e); err != nil {
			return fmt.Errorf("插件 %s 挂载失败: %w", p.Name(), err)
		}
	}
	return nil
}

// Get 按名取插件。
func (r *Registry) Get(name string) (Plugin, bool) {
	for _, p := range r.plugins {
		if p.Name() == name {
			return p, true
		}
	}
	return nil, false
}

// Stdio 按名取进程级入口插件。
func (r *Registry) Stdio(name string) (StdioPlugin, bool) {
	p, ok := r.Get(name)
	if !ok {
		return nil, false
	}
	sp, ok := p.(StdioPlugin)
	return sp, ok
}
