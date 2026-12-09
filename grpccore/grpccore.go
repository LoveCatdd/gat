// Package grpccore 统一响应体（跨传输语义层，零传输依赖）：
// Reply{code, message, data} 与 HTTP core.Response 同构同码段（200 成功；
// 400/401/403/422/429 框架层；500 只留真故障；6000+ 业务码）。
// 业务错误绝不与真故障混码——前端按 code 分支即可识别「正确的 500」。
package grpccore

import (
	"errors"

	"github.com/LoveCatdd/gat/web/bizcode"
)

// Reply 统一响应体（任何传输的响应信封；JSON tag 与 HTTP 响应体一致）。
type Reply struct {
	Code    int32  `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// OK 成功响应（code=200）。
func OK(data any) *Reply {
	return &Reply{Code: bizcode.CodeOK, Message: "ok", Data: data}
}

// BizReject 业务码拒绝（业务错误走业务码，HTTP 语义=200 + code）。
func BizReject(be *bizcode.BizError) *Reply {
	return &Reply{Code: int32(be.Code), Message: be.Message}
}

// ReplyFor err 统一出口（core.FailErr 的跨传输对应物）：
// nil → 成功；*BizError → 业务码拒绝；其他 → 500 真故障（不泄漏内部细节）。
func ReplyFor(err error, data any) *Reply {
	if err == nil {
		return OK(data)
	}
	var be *bizcode.BizError
	if errors.As(err, &be) {
		return BizReject(be)
	}
	return ErrInternal()
}

// ErrInternal 真故障响应（500，通用文案，不泄漏细节）。
func ErrInternal() *Reply {
	return &Reply{Code: bizcode.CodeInternal, Message: "服务器内部错误"}
}

// BizFromReply 从响应体还原业务错误（消费侧：code 业务码 → BizError）。
func BizFromReply(r *Reply) (*bizcode.BizError, bool) {
	if r == nil || !bizcode.IsBizCode(int(r.Code)) {
		return nil, false
	}
	return bizcode.NewBizError(int(r.Code), r.Message), true
}
