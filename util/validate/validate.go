// Package validate：结构化参数校验。分层模型的前三层落点：
// 归一化 → 声明式（tag）→ 跨字段（显式代码）→ 错误聚合；白名单绑定防 Mass Assignment。
// 校验对象是 core 缓存的同一份原始 body 字节（与签名原文一致，禁止重序列化）。
package validate

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"

	"github.com/LoveCatdd/gat/util/observe"
	"github.com/LoveCatdd/gat/web/core"
)

// FieldError 字段级错误：字段路径 + 稳定错误码 + 人类可读描述（对人友好、对机器可定位）。
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Normalizable 归一化钩子：校验前先归一化（trim/大小写/Unicode/时区），否则规则失配。
type Normalizable interface {
	Normalize()
}

// CrossValidator 跨字段/业务约束：声明式框架的弱项，显式写代码（不用表达式黑魔法）。
type CrossValidator interface {
	Validate() []FieldError
}

var engine = validator.New()

// ---------------------------------------------------------------------------
// 错误码映射（稳定枚举：REQUIRED/TYPE/LENGTH/RANGE/FORMAT/ENUM/CROSS/...）
// ---------------------------------------------------------------------------

var tagCodes = map[string]string{
	"required": "REQUIRED", "omitempty": "OPTIONAL",
	"min": "LENGTH", "max": "LENGTH", "len": "LENGTH", "eq": "ENUM", "ne": "ENUM", "oneof": "ENUM",
	"email": "FORMAT", "url": "FORMAT", "uuid": "FORMAT", "uuid4": "FORMAT",
	"datetime": "FORMAT", "alpha": "FORMAT", "alphanum": "FORMAT", "numeric": "FORMAT",
	"numericstr": "FORMAT", "e164": "FORMAT", "boolean": "TYPE", "boolean_str": "TYPE",
	"number": "RANGE", "gt": "RANGE", "gte": "RANGE", "lt": "RANGE", "lte": "RANGE",
}

// ---------------------------------------------------------------------------
// 绑定 + 归一化 + 校验（一次调用完成）
// ---------------------------------------------------------------------------

// BindJSON 严格绑定（未知字段拒绝——白名单优于黑名单）→ 归一化 → 声明式 + 跨字段校验 → 错误聚合。
// 返回 nil 表示通过；否则为全部字段错误（对外 API 聚合一次返回，移动端一次改完）。
func BindJSON(c *gin.Context, obj any) []FieldError {
	raw := core.Body(c)
	if len(raw) == 0 {
		return []FieldError{{Field: "(body)", Code: "REQUIRED", Message: "请求体不能为空"}}
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(obj); err != nil {
		var syntaxErr *json.SyntaxError
		var typeErr *json.UnmarshalTypeError
		switch {
		case errors.As(err, &syntaxErr):
			return []FieldError{{Field: "(body)", Code: "INVALID_JSON", Message: "JSON 语法错误"}}
		case errors.As(err, &typeErr):
			return []FieldError{{Field: typeErr.Field, Code: "TYPE", Message: fmt.Sprintf("字段类型错误，期望 %s", typeErr.Type.String())}}
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			f := strings.Trim(err.Error(), `json: unknown field `)
			return []FieldError{{Field: strings.Trim(f, `"`), Code: "UNKNOWN_FIELD", Message: "未知字段（白名单绑定，拒绝）"}}
		default:
			return []FieldError{{Field: "(body)", Code: "INVALID_JSON", Message: "请求体解析失败"}}
		}
	}
	if n, ok := obj.(Normalizable); ok {
		n.Normalize()
	}
	return Check(obj)
}

// Check 对已绑定对象执行声明式 + 跨字段校验并聚合错误。
func Check(obj any) []FieldError {
	var errs []FieldError
	if err := engine.Struct(obj); err != nil {
		var verrs validator.ValidationErrors
		if errors.As(err, &verrs) {
			for _, fe := range verrs {
				code := "INVALID"
				if c, ok := tagCodes[fe.Tag()]; ok {
					code = c
				}
				errs = append(errs, FieldError{
					Field:   jsonFieldName(obj, fe),
					Code:    code,
					Message: fmt.Sprintf("不满足 %s 约束（%s）", fe.Tag(), fe.Param()),
				})
			}
		} else {
			errs = append(errs, FieldError{Field: "(struct)", Code: "INVALID", Message: "校验失败"})
		}
	}
	if cv, ok := obj.(CrossValidator); ok {
		errs = append(errs, cv.Validate()...)
	}
	return errs
}

func jsonFieldName(obj any, fe validator.FieldError) string {
	t := reflect.TypeOf(obj)
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if f, ok := t.FieldByName(fe.Field()); ok {
		if tag := f.Tag.Get("json"); tag != "" {
			return strings.Split(tag, ",")[0]
		}
	}
	return fe.Field()
}

// Abort 校验拒绝：聚合 400 + 全部字段错误 + 计数（拒绝率突增是高价值告警信号）。
func Abort(c *gin.Context, errs []FieldError) {
	observe.MetricValidationRejects.Inc()
	observe.Event(c, "VALIDATE_REJECT", strings.Join(fieldsOf(errs), ","), "reject")
	core.FailData(c, 400, "参数校验失败", errs)
}

func fieldsOf(errs []FieldError) []string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		out = append(out, e.Field)
	}
	return out
}
