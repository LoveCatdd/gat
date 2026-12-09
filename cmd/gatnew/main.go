// Command gatnew 是 gat 项目脚手架：生成一个可直接运行的 Go Web 项目，
// 默认依赖 github.com/LoveCatdd/gat 的最新版本。
//
// 用法：
//
//	gatnew <project> [-module <module>] [-version <version>] [-path <dir>]
//
// 生成内容：go.mod（go mod init + go get gat）、main.go（装配 + /hello 路由）、
// README.md、.gitignore；生成后执行 go mod tidy 与 go build 校验。
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const gatModule = "github.com/LoveCatdd/gat"

func main() {
	module := flag.String("module", "", "生成项目的 module 路径（默认同项目名）")
	version := flag.String("version", "latest", "gat 依赖版本（默认 latest）")
	path := flag.String("path", "", "生成目录（默认 ./<project>）")
	flag.Parse()

	name := flag.Arg(0)
	if name == "" {
		fmt.Fprintln(os.Stderr, "用法: gatnew <project> [-module <module>] [-version <version>] [-path <dir>]")
		os.Exit(2)
	}
	if *module == "" {
		*module = name
	}
	dir := *path
	if dir == "" {
		dir = name
	}

	if err := generate(dir, *module, *version); err != nil {
		fmt.Fprintln(os.Stderr, "gatnew:", err)
		os.Exit(1)
	}
	fmt.Printf("项目已生成: %s\n\n下一步:\n  cd %s\n  go run .\n", dir, dir)
}

// generate 生成项目并完成依赖解析与构建校验。
func generate(dir, module, version string) error {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("目录已存在且非空: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// go.mod：go mod init + go get gat（默认 latest）
	if err := run(dir, "go", "mod", "init", module); err != nil {
		return err
	}
	if err := run(dir, "go", "get", gatModule+"@"+version); err != nil {
		return err
	}

	files := map[string]string{
		"main.go":    mainGo,
		"README.md":  strings.ReplaceAll(readmeMd, "{{MODULE}}", module),
		".gitignore": gitignore,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}

	// 依赖整理与构建校验：生成即能编译
	if err := run(dir, "go", "mod", "tidy"); err != nil {
		return err
	}
	return run(dir, "go", "build", "./...")
}

// run 在 dir 下执行命令，失败时携带输出。
func run(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return nil
}

// mainGo 生成的入口模板：装配 + /hello 路由。
const mainGo = `package main

import (
	"log/slog"
	"os"

	"github.com/gin-gonic/gin"

	gat "github.com/LoveCatdd/gat"
	"github.com/LoveCatdd/gat/web/core"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	d := gat.Deps{
		Logger: logger,
		// Sign / Auth / Perms / PDP / Mask / Sealer / Idem / Snap：按需注入实现
	}
	router := gat.New(d, func(r *gin.Engine, d gat.Deps) {
		r.GET("/hello", func(c *gin.Context) {
			core.OK(c, gin.H{"message": "hello"})
		})
	})
	addr := ":8080"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	logger.Info("listening", "addr", addr)
	if err := router.Run(addr); err != nil {
		logger.Error("server exit", "err", err)
		os.Exit(1)
	}
}
`

// readmeMd 生成的 README 模板。
const readmeMd = `# {{MODULE}}

基于 [gat](https://github.com/LoveCatdd/gat) 的 Go Web 项目（gatnew 生成）。

## 运行

` + "```bash" + `
go run .        # 默认 :8080（PORT 可覆盖），/hello 返回统一响应体
` + "```" + `
`

// gitignore 生成的 .gitignore。
const gitignore = `*.exe
*.test
*.out
data/
*.log
`
