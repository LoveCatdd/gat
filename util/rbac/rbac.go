// Package rbac 提供授权（AuthZ）：RBAC + ABAC 分层判定。
// PEP（中间件拦截）→ PDP（策略判定）；功能权限判定在服务层，数据权限下沉 SQL 行过滤
// （返回后过滤是常见越权来源：批量查询/导出/统计口径绕过）。
// 工程约束：拒绝优先于允许；判定可追溯（主体/策略/结果入审计）。
package rbac

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// ---------------------------------------------------------------------------
// 权限点（动作 × 客体类型，如 order:export）与功能权限 PEP/PEPs
// ---------------------------------------------------------------------------

// PermStore 权限数据接口。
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

// PEPs 多权限点拦截：perms 全部满足，且 permsOR 非空时 permsOR 任一满足；
// 不满足 403（401/403 语义分开）。条目为空串 panic（fail fast，权限点配置错误）。
// perms/permsOR 皆空时等价不检。perms=["p"] 与 PEP(store, "p") 判定与事件形态一致。
func PEPs(store PermStore, perms, permsOR []string) gin.HandlerFunc {
	for _, p := range perms {
		if p == "" {
			panic("rbac: PEPs perms 条目为空串")
		}
	}
	for _, p := range permsOR {
		if p == "" {
			panic("rbac: PEPs permsOR 条目为空串")
		}
	}
	return func(c *gin.Context) {
		if len(perms) == 0 && len(permsOR) == 0 {
			c.Next() // 空声明=不检
			return
		}
		a := core.ActorFrom(c)
		if a == nil {
			core.Fail(c, http.StatusUnauthorized, "未认证")
			return
		}
		have := store.Perms(*a)
		missing := make([]string, 0, len(perms)+len(permsOR))
		for _, p := range perms {
			if have[p] {
				observe.Event(c, "RBAC_ALLOW", p, "ok")
			} else {
				observe.Event(c, "RBAC_DENY", p, "reject")
				missing = append(missing, p)
			}
		}
		if len(permsOR) > 0 {
			orOK := false
			for _, p := range permsOR {
				if have[p] {
					observe.Event(c, "RBAC_ALLOW", p, "ok")
					orOK = true
				} else {
					observe.Event(c, "RBAC_DENY", p, "reject")
				}
			}
			if !orOK {
				missing = append(missing, permsOR...)
			}
		}
		if len(missing) > 0 {
			core.Fail(c, http.StatusForbidden, fmt.Sprintf("缺少权限点 %s", strings.Join(missing, ",")))
			return
		}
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

// MultiDecision 多项判定结果（deny-overrides：任一项 Allow=false 则整体 false）。
type MultiDecision struct {
	Allow     bool       // 全部判定项 Allow 才为 true
	Decisions []Decision // 逐项结果，顺序与入参一致，每项 PolicyID 可追溯
}

// DecideAll 多项判定入口：逐项判定 + 逐项审计，任一拒绝即整体拒绝（deny-overrides，拒绝优先）。
// 逐项全量求值（不短路）；reqs 为空集合时无判定需求（Allow=true、Decisions 为空）。
func DecideAll(c *gin.Context, pdp PDP, reqs ...Request) MultiDecision {
	ds := make([]Decision, 0, len(reqs))
	allow := true
	for _, req := range reqs {
		d := Decide(c, pdp, req)
		if !d.Allow {
			allow = false
		}
		ds = append(ds, d)
	}
	return MultiDecision{Allow: allow, Decisions: ds}
}
