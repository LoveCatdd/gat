// 业务状态码模型：code 字段承载业务状态码，与 HTTP 状态解耦。
// 码段与 BizError 定义在 bizcode（传输层无关，与 gRPC grpccore 共用）；此处保留别名兼容现有调用。
// 前端按 code 分支：code=500（或 HTTP 500）= 真故障，其余非 200 = 按业务码处理。
package core

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/web/bizcode"
)

// BizError 业务错误（定义在 bizcode：HTTP 与 gRPC 共用）。
type BizError = bizcode.BizError

// NewBizError 构造业务错误。
func NewBizError(code int, message string) *BizError {
	return bizcode.NewBizError(code, message)
}

const keyBizReject = "core.biz_reject"

// FailBiz 业务拒绝：HTTP 200 + code=业务码（不占用 500，前端可识别真故障）。
func FailBiz(c *gin.Context, bizCode int, message string) {
	c.Set(keyBizReject, true)
	c.AbortWithStatusJSON(http.StatusOK, Response{Code: bizCode, Message: message})
}

// FailErr err 的统一出口：
//   - *BizError → 业务码拒绝（HTTP 200 + code=业务码）；
//   - 其他 err → 真故障 500（HTTP 500 + code=500，不泄漏内部细节）。
func FailErr(c *gin.Context, err error) {
	var be *BizError
	if errors.As(err, &be) {
		FailBiz(c, be.Code, be.Message)
		return
	}
	Fail(c, http.StatusInternalServerError, "服务器内部错误")
}

// IsBizReject 本次请求是否被业务码拒绝（幂等/访问日志判定用）。
func IsBizReject(c *gin.Context) bool {
	v, _ := c.Get(keyBizReject)
	b, _ := v.(bool)
	return b
}
