package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/nuclei"
	"github.com/Autumn-27/artex/internal/wordlists"
	actool "github.com/Autumn-27/norma/tool"
)

// run_nuclei 是 P0-1 新建的受控 nuclei 扫描工具（仿 report_finding 的
// 内置工具形态）：worker 用它对本任务资产跑 nuclei 模板扫描，替代模型
// 自己拼 nuclei 命令的旧路（无校验、无解析、无超时分级）。
//
// 硬校验（handler 内做，prompt 里的要求只是复述）：
// - 目标必须是本任务资产：NormalizeTarget 解析 + HostsByTask 归属校验，
// 不在任务资产/范围内的 host 直接拒绝；
// - 模板只能是模板目录（internal/nuclei.TemplatesDir，默认
// /root/nuclei-templates）下的相对路径/目录，不存在、绝对路径、
// ".." 越界一律拒绝；
// - 输出固定写任务工作区 <workDir>/tasks/<taskID>/nuclei-<时间>.jsonl，
// 模型不能指定输出路径；
// - 只把解析后的摘要（命中数 / 模板 id / 等级 / matched-at）返回模型，
// 原始 JSONL 留文件，不塞进上下文；
// - 超时单独分级：默认 600s、上限 600s（toolguard 每调用上限），不改
// internal/toolguard 的全局 DefaultToolTimeoutS（120s）。
// 扫描与模板更新共用同一模板目录：扫描期间持 nuclei.TemplatesMu 读锁，
// 更新持写锁，互不干扰。
//
// 词表约定：后续 ffuf/gobuster/hydra 调用统一引用 internal/wordlists
// （容器内挂载点 /opt/wordlists，旧路径 /usr/share/wordlists，rockyou
// 在内）；本工具不直接用词表，只把约定写进工具说明，供后续工具引用。
func (t *ToolSet) runNuclei() actool.CoreTool {
	return writeTool("run_nuclei",
		"用 nuclei 模板对做漏洞扫描。目标必须是已登记为本任务资产的 URL/host（先用 list_assets 确认，不在任务资产范围内的目标会被拒绝）；模板只取模板目录下的相对路径/目录（留空=跑全部模板），严重度/tags/限速可过滤；结果以 -jsonl 写到任务工作区文件，只返回命中摘要（命中数、模板 id、等级、matched-at），原始 JSONL 留文件不进上下文。命中后用 report_finding 上报（evidence 写摘要 + 输出文件路径）。词表统一在 "+wordlists.Dir+"（旧路径 "+wordlists.LegacyDir+"，rockyou 在内），后续 ffuf/gobuster/hydra 调用引用同一约定。",
		obj(map[string]any{
			"target":     str("待扫目标 URL 或 host[:port][/path]，必填；必须是本任务资产"),
			"templates":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "模板相对路径/目录（相对模板目录，如 http/technologies/nginx-detect.yaml 或 http/missing-security-headers）；留空跑全部模板"},
			"severity":   str("只跑该严重度的模板：info|low|medium|high|critical|unknown；留空不过滤"),
			"tags":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "按 tag 过滤模板，如 [\"cve\",\"rce\"]；留空不过滤"},
			"rate_limit": map[string]any{"type": "integer", "description": "每秒最大请求数，1-150；留空用 nuclei 默认 150"},
			"timeout_ms": map[string]any{"type": "integer", "description": "扫描超时毫秒，默认 600000（10 分钟），范围 60000-600000"},
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target    string   `json:"target"`
				Templates []string `json:"templates"`
				Severity  string   `json:"severity"`
				Tags      []string `json:"tags"`
				RateLimit int      `json:"rate_limit"`
				TimeoutMS int      `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil {
				return actool.Errorf("run_nuclei 需要任务上下文；当前 agent 不在某个任务内运行，该工具不可用"), nil
			}
			if t.as == nil {
				return actool.Errorf("run_nuclei 未启用：AssetStore 未初始化"), nil
			}
			targetURL, host, err := nuclei.NormalizeTarget(a.Target)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hosts, err := t.as.HostsByTask(t.taskID)
			if err != nil {
				return actool.Errorf("查询任务资产失败: " + err.Error()), nil
			}
			if !nuclei.HostAllowed(host, hosts) {
				return actool.Errorf("目标 " + host + " 不在本任务资产范围内：先用 insert_assets 把该资产登记到本任务，或改用任务内已有资产（list_assets 可查）"), nil
			}
			severity, err := nuclei.ValidateSeverity(a.Severity)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tags, err := nuclei.ValidateTags(a.Tags)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resolved := make([]string, 0, len(a.Templates))
			for _, ref := range a.Templates {
				p, err := nuclei.ValidateTemplateRef(ref)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				resolved = append(resolved, p)
			}
			taskDir, err := nucleiTaskDir(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			outName := fmt.Sprintf("nuclei-%s.jsonl", time.Now().Format("20060102-150405"))
			outPath := filepath.Join(taskDir, outName)
			timeoutMS := nuclei.ResolveTimeoutMS(a.TimeoutMS)
			args, err := nuclei.BuildScanArgs(nuclei.ScanOptions{
				TargetURL: targetURL,
				Templates: resolved,
				Severity:  severity,
				Tags:      tags,
				RateLimit: a.RateLimit,
				TimeoutMS: timeoutMS,
				Output:    outPath,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			start := time.Now()
			nuclei.TemplatesMu.RLock()
			res := nuclei.RunScan(ctx, args, taskDir, timeoutMS)
			nuclei.TemplatesMu.RUnlock()
			elapsed := time.Since(start)
			if res.TimedOut {
				return actool.Errorf(fmt.Sprintf("nuclei 扫描超时（%dms）：模板量大时可分 severity/templates 分批扫，或调高 timeout_ms（上限 600000）。部分结果可能已写入 %s", timeoutMS, outName)), nil
			}
			sum, perr := nuclei.ParseJSONLFile(outPath)
			if perr != nil {
				out := strings.TrimSpace(res.Output)
				if len(out) > 2000 {
					out = out[len(out)-2000:]
				}
				return actool.Errorf(fmt.Sprintf("nuclei 输出解析失败（exit %d）: %v\n%s", res.ExitCode, perr, out)), nil
			}
			rel, _ := filepath.Rel(taskDir, outPath)
			return jsonResult(map[string]any{
				"target":        targetURL,
				"output_file":   outName,
				"output_path":   rel,
				"duration_ms":   elapsed.Milliseconds(),
				"timeout_ms":    timeoutMS,
				"exit_code":     res.ExitCode,
				"total":         sum.Total,
				"by_severity":   sum.BySeverity,
				"matches":       sum.Matches,
				"truncated":     sum.Truncated,
				"skipped_lines": sum.SkippedLines,
				"note":          "原始 JSONL 在任务工作区文件里（见 output_file）；上报 finding 时 evidence 只写摘要 + 文件名，不要贴全文。",
			})
		})
}

// nucleiTaskDir returns the task workspace directory
// (<workDir>/tasks/<taskID>/) for the current run. Worker runs carry
// WorkDir=<workDir>/tasks/<taskID>/i<intentID> in RunInfo, so the task dir
// is its parent; main-agent runs already carry the task dir itself.
func nucleiTaskDir(ctx context.Context) (string, error) {
	ri := RunInfoFrom(ctx)
	dir := ri.WorkDir
	if dir == "" {
		return "", fmt.Errorf("run_nuclei 取不到任务工作区（缺少 RunInfo）：请在任务内使用该工具")
	}
	if ri.IntentID > 0 {
		dir = filepath.Dir(dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建任务工作区失败: %v", err)
	}
	return dir, nil
}
