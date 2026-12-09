// Package rbac：授权（AuthZ）——RBAC 打底 + ABAC 细化。
// PEP（中间件拦截）→ PDP（策略判定）；功能权限判定在服务层，数据权限下沉 SQL 行过滤
// （返回后过滤是常见越权来源：批量查询/导出/统计口径绕过）。
// 工程约束：拒绝优先于允许；判定可追溯（主体/策略/结果入审计）。
package rbac

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// ---------------------------------------------------------------------------
// 权限点（动作 × 客体类型，如 order:export）与功能权限 PEP
// ---------------------------------------------------------------------------

// PermStore 权限数据接口（升级位：缓存 + 版本号失效广播）。
type PermStore interface {
	Perms(actor core.Actor) map[string]bool
	ScopeOf(actor core.Actor) Scope
	DeptOf(actor core.Actor) string
}

// String 数据范围名称。
func (s Scope) String() string {
	switch s {
	case ScopeAll:
		return "all"
	case ScopeDeptBelow:
		return "dept_below"
	case ScopeDept:
		return "dept"
	default:
		return "self"
	}
}

// PEP 功能权限拦截：路由策略给出所需权限点，不满足 403（401/403 语义分开）。
func PEP(store PermStore, perm string) gin.HandlerFunc {
	return func(c *gin.Context) {
		a := core.ActorFrom(c)
		if a == nil {
			core.Fail(c, http.StatusUnauthorized, "未认证")
			return
		}
		if !store.Perms(*a)[perm] {
			observe.Event(c, "RBAC_DENY", perm, "reject")
			core.Fail(c, http.StatusForbidden, fmt.Sprintf("缺少权限点 %s", perm))
			return
		}
		observe.Event(c, "RBAC_ALLOW", perm, "ok")
		c.Next()
	}
}

// ---------------------------------------------------------------------------
// 数据权限：行过滤下沉（全部 / 本部门及以下 / 本部门 / 仅本人）
// ---------------------------------------------------------------------------

// Scope 数据范围层级。
type Scope int

const (
	ScopeAll       Scope = iota // 全部数据
	ScopeDeptBelow              // 本部门及以下
	ScopeDept                   // 本部门
	ScopeSelf                   // 仅本人
)

// Where 生成 SQL 行过滤片段（判定写进查询条件，不写在返回后）。
// 调用方拼接：where, args := scope.Where("t.dept_id", "t.owner_id", actorDept, actorID)
func (s Scope) Where(deptCol, ownerCol string, actorDept, actorID string) (string, []any) {
	switch s {
	case ScopeAll:
		return "1=1", nil
	case ScopeDeptBelow:
		// 简化为本部门（层级树展开在业务域完成）
		return deptCol + " = ?", []any{actorDept}
	case ScopeDept:
		return deptCol + " = ?", []any{actorDept}
	default: // ScopeSelf
		return ownerCol + " = ?", []any{actorID}
	}
}

// ---------------------------------------------------------------------------
// ABAC：PDP 策略判定（上下文/归属/职责分离）
// ---------------------------------------------------------------------------

// Request 判定四要素：主体(S) + 客体(R) + 动作(A) + 上下文(E)。
// ResourceType/ResourceID 构成客体 UID（Cedar 实体定位），Resource 为客体属性。
type Request struct {
	Actor        core.Actor
	Action       string
	ResourceType string
	ResourceID   string
	Resource     map[string]any
	Context      map[string]any
}

// Decision 判定结果（命中策略 ID 入审计，可追溯）。
type Decision struct {
	Allow    bool
	PolicyID string
}

// PDP 策略判定引擎接口（实现见 cedar.go：Cedar 策略引擎）。
type PDP interface {
	Evaluate(req Request) Decision
}

// Decide 便捷入口：判定 + 审计。
func Decide(c *gin.Context, pdp PDP, req Request) Decision {
	d := pdp.Evaluate(req)
	res := "reject"
	if d.Allow {
		res = "ok"
	}
	observe.Event(c, "ABAC_"+req.Action, d.PolicyID, res)
	return d
}
