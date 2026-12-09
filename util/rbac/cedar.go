package rbac

import (
	"fmt"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"
)

// CedarPDP Cedar 策略引擎（AWS Cedar，cedar-go）。
// 语义映射：
//   - 判定四要素 → Cedar PARC（Principal/Action/Resource/Context）；
//   - 拒绝优先（deny-overrides）→ Cedar 原生语义：任一 forbid 命中即 Deny；
//   - 默认拒绝 → Cedar 闭世界：无 permit 命中即 Deny；
//   - 策略即代码：Cedar DSL 文本为单一事实源，@id 注解 = 命中策略 ID（入审计，可追溯）。
type CedarPDP struct {
	policies *cedar.PolicySet
	names    map[cedar.PolicyID]string // PolicySet 内部键 → 稳定策略 ID（@id 注解）
}

// NewCedarPDP 从 Cedar 策略源文本构建 PDP。策略示例：
//
//	@id("reveal-owner")
//	permit(principal, action == Action::"reveal", resource)
//	when { resource.owner == principal.sub };
//
//	@id("reveal-block-batch")
//	forbid(principal, action == Action::"reveal", resource)
//	when { (context has batch) && context.batch == true };
func NewCedarPDP(policySrc string) (*CedarPDP, error) {
	ps, err := cedar.NewPolicySetFromBytes("policies.cedar", []byte(policySrc))
	if err != nil {
		return nil, fmt.Errorf("解析 Cedar 策略失败: %w", err)
	}
	// cedar-go 的 PolicySet 键是自动生成的位置名（policy0…）；@id 注解才是稳定策略 ID
	names := map[cedar.PolicyID]string{}
	for id, pol := range ps.All() {
		if v, ok := pol.Annotations()[cedar.AnnotationKey("id")]; ok && v != "" {
			names[id] = string(v)
		} else {
			names[id] = string(id)
		}
	}
	return &CedarPDP{policies: ps, names: names}, nil
}

// Evaluate 求值：构造请求实体（按次构造，实体属性随请求变化）→ Cedar 授权 → 映射决策。
func (p *CedarPDP) Evaluate(req Request) Decision {
	entities, creq := buildCedarRequest(req)
	decision, diag := p.policies.IsAuthorized(entities, creq)

	ids := make([]string, 0, len(diag.Reasons))
	for _, r := range diag.Reasons {
		ids = append(ids, p.nameOf(r.PolicyID))
	}
	if decision == cedar.Allow {
		return Decision{Allow: true, PolicyID: strings.Join(ids, ",")}
	}
	if len(ids) > 0 {
		// Deny 且有命中：命中的 forbid（可能伴随 permit）——拒绝优先
		return Decision{Allow: false, PolicyID: strings.Join(ids, ",")}
	}
	return Decision{Allow: false, PolicyID: "default-deny"}
}

func (p *CedarPDP) nameOf(id cedar.PolicyID) string {
	if n, ok := p.names[id]; ok {
		return n
	}
	return string(id)
}

// buildCedarRequest 四要素 → Cedar 实体与请求：
// 主体 User::<sub>（属性 sub/act/client_id）、客体 <ResourceType>::<ResourceID>（属性=Resource map）、
// 动作 Action::<name>、上下文 Context map → Cedar Record。
func buildCedarRequest(req Request) (cedar.EntityMap, cedar.Request) {
	pUID := cedar.NewEntityUID(cedar.EntityType("User"), cedar.String(req.Actor.Sub))
	rType := req.ResourceType
	if rType == "" {
		rType = "Resource"
	}
	rUID := cedar.NewEntityUID(cedar.EntityType(rType), cedar.String(req.ResourceID))
	aUID := cedar.NewEntityUID(cedar.EntityType("Action"), cedar.String(req.Action))

	entities := cedar.EntityMap{
		pUID: {UID: pUID, Attributes: toRecord(map[string]any{
			"sub": req.Actor.Sub, "act": req.Actor.Act, "client_id": req.Actor.ClientID,
		})},
		rUID: {UID: rUID, Attributes: toRecord(req.Resource)},
		aUID: {UID: aUID, Attributes: cedar.NewRecord(cedar.RecordMap{})},
	}
	creq := cedar.Request{
		Principal: pUID,
		Action:    aUID,
		Resource:  rUID,
		Context:   toRecord(req.Context),
	}
	return entities, creq
}

// toRecord Go 属性 map → Cedar Record（string/bool/整数/浮点；nil 与未知类型跳过）。
func toRecord(m map[string]any) cedar.Record {
	rm := cedar.RecordMap{}
	for k, v := range m {
		if val, ok := toCedarValue(v); ok {
			rm[cedar.String(k)] = val
		}
	}
	return cedar.NewRecord(rm)
}

func toCedarValue(v any) (cedar.Value, bool) {
	switch x := v.(type) {
	case string:
		return cedar.String(x), true
	case bool:
		return cedar.Boolean(x), true
	case int:
		return cedar.Long(x), true
	case int64:
		return cedar.Long(x), true
	case float64:
		return cedar.Long(int64(x)), true
	default:
		return nil, false
	}
}
