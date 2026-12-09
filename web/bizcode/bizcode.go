// Package bizcode：业务状态码字典与业务错误——传输层无关，HTTP（core）与 gRPC（grpccore）共用。
// 这是两个传输层之间唯一可直接复用的语义层：码段约定、业务错误类型、真故障语义。
package bizcode

// 码段约定（HTTP 与 gRPC 两侧一致）：
//
//	200                成功
//	400/401/403/422/429 框架层（校验/认证/权限/幂等误用/限流）
//	500                只留真故障（未知异常，不泄漏内部细节）
//	6000+              业务错误（业务码段）
const (
	CodeOK              = 200
	CodeBadRequest      = 400
	CodeUnauthenticated = 401
	CodeForbidden       = 403
	CodeUnprocessable   = 422
	CodeTooManyRequests = 429
	CodeInternal        = 500

	CodeBizMin = 6000 // 业务码段起点
)

// BizError 业务错误：走到 err 逻辑后拒绝本次请求，携带业务状态码（非 500）。
type BizError struct {
	Code    int    // 业务状态码（6000+ 段）
	Message string // 对人友好的拒绝原因
}

func (e *BizError) Error() string { return e.Message }

// NewBizError 构造业务错误。
func NewBizError(code int, message string) *BizError {
	return &BizError{Code: code, Message: message}
}

// IsBizCode 是否业务码（6000+）。
func IsBizCode(code int) bool { return code >= CodeBizMin }
