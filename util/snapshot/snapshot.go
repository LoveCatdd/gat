// Package snapshot 提供流量快照（B+A 叠加）：
// B=采样记录（Config.Rate 比例的请求记 query/请求体/响应体），
// A=错误必采（5xx 真故障/业务码拒绝无论是否采样都落快照）——静默逻辑 bug 靠 B 命中，
// 错误路径靠 A 兜底；滚动留存（Config.KeepDays）可过期。
//
// 与审计分层：审计（五要素、永久、不记报文）管合规；快照（报文、短期）管复现。
// trace_id 与访问日志/审计互查，是复现逻辑 bug 的输入原料。
package snapshot

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/LoveCatdd/gat/web/core"
)

// Config 快照配置。
type Config struct {
	Dir      string   // 快照目录（默认 data/snap）
	KeepDays int      // 留存天数（默认 7，含今天）
	Rate     int      // 采样率百分比 0-100（默认 1；100=全流量，0=仅错误必采 A）
	BodyMax  int      // 单体最大字节（默认 1MB，超出截断并标记）
	Exclude  []string // 排除路径（默认 /metrics /mcp：指标与流式端点不快照）
}

// Entry 一条流量快照（JSON 行，按日文件）。
type Entry struct {
	Time      string `json:"ts"`
	TraceID   string `json:"trace_id"`
	Actor     string `json:"actor"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Query     string `json:"query"`
	Route     string `json:"route"`
	Status    int    `json:"status"`
	ReqBody   string `json:"req_body"`
	RespBody  string `json:"resp_body"`
	Truncated bool   `json:"truncated,omitempty"`
	Sampled   bool   `json:"sampled"` // true=采样命中（B）；false=错误必采（A）
}

// Logger 流量快照存储：按日文件、滚动留存、并发安全（写失败不影响请求，排障层尽力而为）。
type Logger struct {
	cfg Config
	mu  sync.Mutex
	day string
	f   *os.File
}

// New 构建快照存储：建目录、清理过期文件（启动即生效）。
func New(cfg Config) (*Logger, error) {
	if cfg.Dir == "" {
		cfg.Dir = "data/snap"
	}
	if cfg.KeepDays <= 0 {
		cfg.KeepDays = 7
	}
	if cfg.Rate < 0 {
		cfg.Rate = 0
	}
	if cfg.Rate > 100 {
		cfg.Rate = 100
	}
	if cfg.BodyMax <= 0 {
		cfg.BodyMax = 1 << 20
	}
	if len(cfg.Exclude) == 0 {
		cfg.Exclude = []string{"/metrics", "/mcp"}
	}
	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, err
	}
	l := &Logger{cfg: cfg}
	l.prune() // 启动即清过期
	return l, nil
}

// Middleware 流量快照中间件（B+A）：采样记录全流量；错误请求必采。
func (l *Logger) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if l == nil || l.excluded(c.Request.URL.Path) {
			c.Next()
			return
		}
		w := &capWriter{ResponseWriter: c.Writer, max: l.cfg.BodyMax}
		c.Writer = w
		c.Next()

		status := c.Writer.Status()
		errorHit := status >= 500 || core.IsBizReject(c) // A：真故障/业务码拒绝必采
		sampled := l.cfg.Rate > 0 && rand.Intn(100) < l.cfg.Rate
		if !errorHit && !sampled {
			return
		}

		actor := "-"
		if a := core.ActorFrom(c); a != nil {
			actor = a.Sub
		}
		reqBody := string(core.Body(c))
		trunc := w.trunc || len(reqBody) > l.cfg.BodyMax
		if len(reqBody) > l.cfg.BodyMax {
			reqBody = reqBody[:l.cfg.BodyMax]
		}
		_ = l.append(Entry{ // 排障层尽力而为：写失败不打断请求
			Time:      time.Now().UTC().Format(time.RFC3339Nano),
			TraceID:   core.TraceID(c),
			Actor:     actor,
			Method:    c.Request.Method,
			Path:      c.Request.URL.Path,
			Query:     c.Request.URL.RawQuery,
			Route:     c.FullPath(),
			Status:    status,
			ReqBody:   reqBody,
			RespBody:  w.String(),
			Truncated: trunc,
			Sampled:   sampled && !errorHit,
		})
	}
}

func (l *Logger) excluded(path string) bool {
	for _, p := range l.cfg.Exclude {
		if path == p {
			return true
		}
	}
	return false
}

// append 写一条快照（按日滚动文件；跨日自动轮转并清理过期）。
func (l *Logger) append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	today := time.Now().Format("2006-01-02")
	if l.f == nil || today != l.day {
		if l.f != nil {
			_ = l.f.Close()
		}
		f, err := os.OpenFile(filepath.Join(l.cfg.Dir, today+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		l.f, l.day = f, today
		l.pruneLocked() // 轮转时清理过期
	}
	return json.NewEncoder(l.f).Encode(e)
}

// Close 收尾关闭当前文件。
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

// prune 清理过期快照文件（保留 KeepDays 天，含今天）。
func (l *Logger) prune() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked()
}

func (l *Logger) pruneLocked() {
	cutoff := time.Now().AddDate(0, 0, -(l.cfg.KeepDays - 1)).Format("2006-01-02")
	entries, err := os.ReadDir(l.cfg.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		day := strings.TrimSuffix(e.Name(), ".log")
		if _, err := time.Parse("2006-01-02", day); err != nil {
			continue // 非日期文件不归本组件管
		}
		if day < cutoff { // ISO 日期字符串可比大小
			_ = os.Remove(filepath.Join(l.cfg.Dir, e.Name()))
		}
	}
}

// capWriter 响应捕获（透传 + 截断缓冲）：流式端点已被 Exclude 排除。
type capWriter struct {
	gin.ResponseWriter
	max   int
	buf   bytes.Buffer
	trunc bool
}

func (w *capWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b) // 先透传，客户端不受影响
	room := w.max - w.buf.Len()
	if room > 0 {
		if len(b) > room {
			w.buf.Write(b[:room])
			w.trunc = true
		} else {
			w.buf.Write(b)
		}
	} else if len(b) > 0 {
		w.trunc = true
	}
	return n, err
}

func (w *capWriter) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

func (w *capWriter) String() string { return w.buf.String() }
