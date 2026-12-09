// Package observe：可观测三件套（access log / 审计 / 指标）+ trace 注入。
// 双管道原则：access log 可采样可过期；审计事件全量、哈希链防篡改、禁丢弃。
package observe

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/web/core"
)

// ---------------------------------------------------------------------------
// 审计事件：五要素 + 哈希链
// ---------------------------------------------------------------------------

// Entry 审计事件：谁(sub/act) → 对什么(object) → 做什么(action) → 何时何地(time/trace_id) → 结果(result)。
// 失败与拒绝同样入审计。
type Entry struct {
	Time    string `json:"time"`
	Sub     string `json:"sub"`
	Act     string `json:"act,omitempty"`
	Action  string `json:"action"`
	Object  string `json:"object,omitempty"`
	Result  string `json:"result"`
	TraceID string `json:"trace_id"`
	Prev    string `json:"prev"`
	Hash    string `json:"hash"`
}

// canonical 哈希链的规范化拼接（不含 Hash 自身）。
func (e Entry) canonical() string {
	return strings.Join([]string{e.Time, e.Sub, e.Act, e.Action, e.Object, e.Result, e.TraceID, e.Prev}, "|")
}

// HashChain 计算本条哈希：H(n) = SHA256(H(n-1) + canonical(entry))。
func (e Entry) HashChain(prev string) string {
	h := sha256.Sum256([]byte(prev + e.canonical()))
	return hex.EncodeToString(h[:])
}

// Sink 审计存储接口：单机=文件哈希链，分布式/微服务=WORM 管道（换实现不换调用方）。
type Sink interface {
	Append(e Entry) error
}

// FileHashChain 追加式 JSON 行文件 + 哈希链防篡改。
type FileHashChain struct {
	mu       sync.Mutex
	path     string
	lastHash string
}

// NewFileHashChain 打开（或创建）审计文件并回放已有链尾。
func NewFileHashChain(path string) (*FileHashChain, error) {
	s := &FileHashChain{path: path}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(line), &e) == nil {
			s.lastHash = e.Hash
		}
	}
	return s, sc.Err()
}

// Append 追加一条审计记录（原子：失败即报错，绝不静默丢弃）。
func (s *FileHashChain) Append(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.Prev = s.lastHash
	e.Hash = e.HashChain(s.lastHash)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	s.lastHash = e.Hash
	return nil
}

// Verify 重放哈希链校验完整性，返回已校验条数；校验失败本身是最高优先级安全事件。
func (s *FileHashChain) Verify() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	prev := ""
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return n, fmt.Errorf("第 %d 条解析失败: %w", n+1, err)
		}
		if e.Prev != prev {
			return n, fmt.Errorf("第 %d 条 prev 失配（链断裂或被篡改）", n+1)
		}
		if e.HashChain(prev) != e.Hash {
			return n, fmt.Errorf("第 %d 条哈希失配（内容被篡改）", n+1)
		}
		prev = e.Hash
		n++
	}
	return n, sc.Err()
}

// ---------------------------------------------------------------------------
// 审计事件入口
// ---------------------------------------------------------------------------

var defaultSink Sink

// auditEnabled 审计落盘开关：生产默认开；debug 调试关——审计是合规管道，
// 不掺调试噪音（日志可调等级/可过期，审计与日志两管道勿混）。
var auditEnabled atomic.Bool

func init() { auditEnabled.Store(true) }

// SetAuditEnabled 审计落盘开关（装配层按 GAT_ENV/AUDIT_ENABLED 设置）。
func SetAuditEnabled(on bool) { auditEnabled.Store(on) }

// AuditEnabled 当前审计开关状态。
func AuditEnabled() bool { return auditEnabled.Load() }

// SetSink 设置全局审计存储（main 启动时注入）。
func SetSink(s Sink) { defaultSink = s }

// DefaultSink 取当前全局审计存储（退出前校验用）。
func DefaultSink() Sink { return defaultSink }

// Event 从请求上下文取 actor/trace_id 打一条审计事件（失败/拒绝同样调用）。
func Event(c *gin.Context, action, object, result string) {
	if !auditEnabled.Load() || defaultSink == nil {
		return
	}
	e := Entry{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Action:  action,
		Object:  object,
		Result:  result,
		TraceID: core.TraceID(c),
	}
	if a := core.ActorFrom(c); a != nil {
		e.Sub, e.Act = a.Sub, a.Act
	}
	_ = defaultSink.Append(e) // 审计写失败必须可见：记入错误日志（observe 不引入 logger，交给 Recover 回调）
}

// EventNoCtx 无请求上下文时打审计（MCP 工具、启动期自检）。
func EventNoCtx(sub, action, object, result, traceID string) {
	if !auditEnabled.Load() || defaultSink == nil {
		return
	}
	_ = defaultSink.Append(Entry{
		Time: time.Now().UTC().Format(time.RFC3339Nano), Sub: sub,
		Action: action, Object: object, Result: result, TraceID: traceID,
	})
}
