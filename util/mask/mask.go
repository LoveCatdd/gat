// Package mask：脱敏后依旧可查。三位一体执行：存储（掩码列 + 影子列）→ 查询（同算法转换）→ 展示（动态掩码）。
// 影子列方案：展示列存掩码，索引列存 HMAC-SHA256(密钥, 原值)；查询词走同一转换比对影子列。
// 低熵字段（手机号/身份证）必须加盐（HMAC 密钥）+ 访问控制，否则可被彩虹表反查。
// 明文回显是特权操作：权限门槛 + 必审计双配套。
package mask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ---------------------------------------------------------------------------
// 展示脱敏（只是展示手段，不是存储保护）
// ---------------------------------------------------------------------------

// Phone 手机号掩码：138****5678（保留前 3 后 4）。
func Phone(s string) string { return genericMask(s, 3, 4) }

// IDCard 证件号掩码：保留前 4 后 4。
func IDCard(s string) string { return genericMask(s, 4, 4) }

// Generic 通用掩码：保留头尾各 keep 位。
func Generic(s string, head, tail int) string { return genericMask(s, head, tail) }

func genericMask(s string, head, tail int) string {
	r := []rune(s)
	n := len(r)
	if n == 0 {
		return ""
	}
	if head+tail >= n {
		return strings.Repeat("*", n)
	}
	return string(r[:head]) + strings.Repeat("*", n-head-tail) + string(r[n-tail:])
}

// ---------------------------------------------------------------------------
// 影子列：HMAC-SHA256 索引（确定性映射：同明文 → 同索引，支持等值/去重/关联）
// ---------------------------------------------------------------------------

// Pair 掩码列 + 影子列（成对写入）。
type Pair struct {
	Masked string // 展示列
	Index  string // 影子列：HMAC-SHA256(key, 原值)
}

// Sealer 影子列封装（密钥来自配置/KMS，绝不硬编码；轮换走双影子列过渡）。
type Sealer struct {
	key []byte
}

// NewSealer 用 HMAC 密钥构造（生产环境从 KMS 取）。
func NewSealer(key []byte) *Sealer { return &Sealer{key: key} }

// Seal 明文 → 掩码列 + 影子列（masked 由调用方按字段类型选择掩码函数）。
func (s *Sealer) Seal(masked, plain string) Pair {
	return Pair{Masked: masked, Index: s.IndexOf(plain)}
}

// IndexOf 查询词同算法转换：查影子列 = 查明文。
func (s *Sealer) IndexOf(plain string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(plain))
	return hex.EncodeToString(mac.Sum(nil))
}

// ---------------------------------------------------------------------------
// 内存金库（存储接口；升级位=影子列进 DB 索引列 + 令牌化金库）
// ---------------------------------------------------------------------------

// Store 可查询脱敏存储接口。
type Store interface {
	Put(id string, p Pair, plain string)
	FindByIndex(idx string) []string // 命中的记录 id（等值查询能力）
	Get(id string) (masked, plain string, ok bool)
}

// 存储实现由业务注入（真实业务接 DB 影子列 + 金库）；核心不含模拟实现（内存替身仅在 test 包）。
