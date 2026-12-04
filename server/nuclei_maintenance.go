package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/internal/nuclei"
)

// nuclei 模板自动更新（P0-1）：独立维护 goroutine，不走 agent 会话。
// 形态仿 evidence.Store.RunGC（hourly ticker + 持久化状态）：
//   - 启动后 1 分钟首检，之后每小时检查一次；
//   - 只有距上次成功 ≥24h（或从未成功过）才跑 nuclei -update-templates；
//   - 上次成功时间写 settings 表（key 见下，GetSetting/SetSetting 模式，
//     seedFindingRetester 是先例）；
//   - 更新与扫描共用同一模板目录：更新时 nuclei.UpdateTemplates 持
//     TemplatesMu 写锁，扫描持读锁，互不干扰。
// 超时：更新用 10 分钟独立 ctx（模板下载可能慢），不碰
// internal/toolguard 的全局超时常量。

const settingNucleiTemplatesUpdatedAt = "nuclei_templates_updated_at"

const (
	nucleiTemplateUpdateInterval = 24 * time.Hour
	nucleiTemplateUpdateTimeout  = 10 * time.Minute
	nucleiTemplateUpdaterDelay   = time.Minute
	nucleiTemplateUpdaterTick    = time.Hour
)

func (s *Server) runNucleiTemplateUpdater(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(nucleiTemplateUpdaterDelay):
	}
	s.updateNucleiTemplatesOnce(ctx)
	ticker := time.NewTicker(nucleiTemplateUpdaterTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.updateNucleiTemplatesOnce(ctx)
		}
	}
}

func (s *Server) updateNucleiTemplatesOnce(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if v, ok, _ := s.m.pg.GetSetting(settingNucleiTemplatesUpdatedAt); ok {
		if last, err := time.Parse(time.RFC3339, v); err == nil && time.Since(last) < nucleiTemplateUpdateInterval {
			return
		}
	}
	uctx, cancel := context.WithTimeout(ctx, nucleiTemplateUpdateTimeout)
	defer cancel()
	count, err := nuclei.UpdateTemplates(uctx, nuclei.TemplatesDir())
	if err != nil {
		log.Printf("[nuclei] template update failed: %v", err)
		return
	}
	if err := s.m.pg.SetSettingContext(ctx, settingNucleiTemplatesUpdatedAt, time.Now().UTC().Format(time.RFC3339)); err != nil {
		log.Printf("[nuclei] save last-update time failed: %v", err)
		return
	}
	log.Printf("[nuclei] templates updated: %d templates in %s", count, nuclei.TemplatesDir())
}
