// Package userctx 用户信息上下文（userWebCtx）：
// prehandler 在管道最前默认存入 gin.Context，From 永远返回非 nil（不存在即创建并挂载），
// 业务无需管理上下文是否存在。自定义字段走结构体继承：开发者定义结构体嵌入 Ctx，
// 经 FromOf[T] 泛型入口整体接管用户上下文——主动权完全交给开发者。
//
// 线程/协程安全：同一请求内派生的协程并发访问安全——holder 以 RWMutex 保护
// 创建/类型迁移/字段读写；同步流程可直读直写（From/FromOf 指针），一旦存在并发，
// 走作用域 API（Read/Update 系列，锁内执行）或取值副本（Snapshot 系列）后携带。
package userctx

import (
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/web/core"
)

// Ctx 用户信息上下文基础结构（无锁值语义：可安全拷贝，加锁由 holder 统一承担）。
type Ctx struct {
	core.Actor         // Sub（主体唯一 ID）/Act（认证方式）/ClientID（来源应用）：审计、限流与幂等主体键、归属比对
	Name        string // 登录名/工号：审计可读主体、单据留痕（操作人可追溯）
	DisplayName string // 显示名（姓名/昵称）：单据与前端展示
	DeptID      string // 归属部门：数据权限行过滤（Scope.Where）、单据部门归属
}

// Base 返回内嵌基础上下文；嵌入 Ctx 的自定义结构体经方法提升自动满足 Context 接口。
func (u *Ctx) Base() *Ctx { return u }

// Context 可继承的用户上下文接口：任意嵌入 Ctx 的结构体即自动实现。
type Context interface {
	Base() *Ctx
}

const ctxKey = "gat/userctx"

// ---------------------------------------------------------------------------
// holder：请求内共享容器（协程安全核心）
// ---------------------------------------------------------------------------

// holder 请求内用户上下文容器：一次挂载后不再改动 gin.Context 存储，
// 自身以 RWMutex 保护读取/创建/类型迁移——挂载后的并发访问全部走这把锁。
type holder struct {
	mu sync.RWMutex
	uc Context
}

// holderOf 取容器。预处理器（请求单协程阶段）挂载后，其余协程只读 gin.Context 存储；
// 未挂载时懒创建（仅限单协程阶段调用，如测试）。
func holderOf(c *gin.Context) *holder {
	if v, ok := c.Get(ctxKey); ok {
		if h, ok := v.(*holder); ok && h != nil {
			return h
		}
	}
	h := &holder{}
	c.Set(ctxKey, h)
	return h
}

// ---------------------------------------------------------------------------
// 挂载与读取
// ---------------------------------------------------------------------------

// PreHandler 预处理器：管道默认挂载（单协程阶段完成一次 c.Set，之后并发只读存储）。
// 开发者自定义结构体可换用 PreHandlerOf[T]，或在填充器里 FromOf[T] 接管（自动迁移）。
func PreHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		holderOf(c)
		c.Next()
	}
}

// PreHandlerOf 开发者自定义结构体的预处理器（结构体嵌入 Ctx 即可）。
func PreHandlerOf[T any]() gin.HandlerFunc {
	return func(c *gin.Context) {
		FromOf[T](c)
		c.Next()
	}
}

// From 基础读点：永远返回非 nil——默认 Ctx 自动创建；已挂自定义结构体时返回其内嵌 Ctx。
// 同步流程直读直写安全；并发访问请用 Read/Update 或 Snapshot。
func From(c *gin.Context) *Ctx {
	h := holderOf(c)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.uc == nil {
		h.uc = &Ctx{}
	}
	return h.uc.Base()
}

// FromOf 开发者自定义结构体入口（主动权完全交给开发者）：定义结构体嵌入 Ctx，
// FromOf[MyCtx](c) 不存在即创建并挂载，同类型复用；管道默认创建的基础 Ctx
// （含已填充字段）自动迁移进新结构体的内嵌 Ctx。
// T 未嵌入 Ctx、或同一请求出现第二种上下文类型 → panic（fail fast，装配错误）。
func FromOf[T any](c *gin.Context) *T {
	t := new(T)
	uc, ok := any(t).(Context)
	if !ok {
		panic("userctx: FromOf 类型必须嵌入 userctx.Ctx")
	}
	h := holderOf(c)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.uc == nil {
		h.uc = uc
		return t
	}
	if same, ok := any(h.uc).(*T); ok { // 经 any 中转：泛型指针断言合法（约束无法静态证明）
		return same
	}
	if def, ok := h.uc.(*Ctx); ok { // 默认 Ctx → 基础字段迁移进自定义结构体
		*uc.Base() = *def
		h.uc = uc
		return t
	}
	panic("userctx: 同一请求只允许一种用户上下文类型")
}

// BindActor 绑定可信 actor（认证层调用）：同步写 core.Actor（审计/PEP 兼容读点）
// 与用户上下文基础字段（规范读点），单一来源不发散；自定义结构体同样生效。
func BindActor(c *gin.Context, a *core.Actor) {
	h := holderOf(c)
	h.mu.Lock()
	if h.uc == nil {
		h.uc = &Ctx{}
	}
	h.uc.Base().Actor = *a
	h.mu.Unlock()
	core.SetActor(c, a)
}

// ---------------------------------------------------------------------------
// 协程安全访问：作用域（锁内执行）与值副本
// ---------------------------------------------------------------------------

// Read 只读作用域（RLock 内执行 fn）：可与其它 Read 并发。
func Read(c *gin.Context, fn func(*Ctx)) {
	_ = From(c) // 确保存在
	h := holderOf(c)
	h.mu.RLock()
	defer h.mu.RUnlock()
	fn(h.uc.Base())
}

// Update 写作用域（Lock 内执行 fn）：与一切读写互斥。
func Update(c *gin.Context, fn func(*Ctx)) {
	_ = From(c)
	h := holderOf(c)
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(h.uc.Base())
}

// ReadOf 自定义结构体只读作用域（RLock 内执行 fn）。
func ReadOf[T any](c *gin.Context, fn func(*T)) {
	t := FromOf[T](c)
	h := holderOf(c)
	h.mu.RLock()
	defer h.mu.RUnlock()
	fn(t) // 挂载后类型恒定：h.uc 即 *T
}

// UpdateOf 自定义结构体写作用域（Lock 内执行 fn）。
func UpdateOf[T any](c *gin.Context, fn func(*T)) {
	t := FromOf[T](c)
	h := holderOf(c)
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(t)
}

// Snapshot 取基础字段值副本（RLock 内拷贝）：派生协程长期持有/跨 goroutine 传递用。
// 副本脱离锁保护，之后各随其变、互不影响。
func Snapshot(c *gin.Context) Ctx {
	_ = From(c)
	h := holderOf(c)
	h.mu.RLock()
	defer h.mu.RUnlock()
	return *h.uc.Base()
}

// SnapshotOf 取自定义结构体值副本（浅拷贝：map/slice/指针字段仍共享底层）。
func SnapshotOf[T any](c *gin.Context) T {
	t := FromOf[T](c)
	h := holderOf(c)
	h.mu.RLock()
	defer h.mu.RUnlock()
	return *t
}
