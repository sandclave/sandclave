package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/vm"
)

func cellIDFromReq(r *http.Request) string {
	return metrics.CellIDFromContext(r.Context())
}

func (u *UI) hostOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cellIDFromReq(r) != "" {
			writeErr(w, http.StatusForbidden, "endpoint is not available in virtual cell mode")
			return
		}
		next(w, r)
	}
}

func (u *UI) cellsReady(w http.ResponseWriter) (*cells.Store, bool) {
	if u.deps.Cells == nil {
		writeErr(w, http.StatusServiceUnavailable, "virtual cells are not enabled on this instance")
		return nil, false
	}
	return u.deps.Cells, true
}

func (u *UI) requireActiveCell(w http.ResponseWriter, ctx context.Context, cellID string) (cells.Cell, bool) {
	st, ok := u.cellsReady(w)
	if !ok {
		return cells.Cell{}, false
	}
	c, err := st.GetCell(ctx, cellID)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return cells.Cell{}, false
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return cells.Cell{}, false
	}
	if c.Status != cells.StatusActive {
		writeErr(w, http.StatusForbidden, "cell is suspended")
		return cells.Cell{}, false
	}
	return c, true
}

func (u *UI) handleCellsList(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	list, err := st.ListCells(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cells": list})
}

type cellCreateReq struct {
	ID                     string `json:"id"`
	OwnerUserID            string `json:"owner_user_id"`
	Plan                   string `json:"plan"`
	MaxAgents              int    `json:"max_agents"`
	MaxChannels            int    `json:"max_channels"`
	MaxSessions            int    `json:"max_sessions"`
	DailyMicroUSDCap       int64  `json:"daily_micro_usd_cap"`
	MaxMemoryBytes         *int64 `json:"max_memory_bytes,omitempty"`
	MaxTaskMemoryBytes     *int64 `json:"max_task_memory_bytes,omitempty"`
	MaxStorageBytes        *int64 `json:"max_storage_bytes,omitempty"`
	DailyBandwidthBytesCap *int64 `json:"daily_bandwidth_bytes_cap,omitempty"`
	DailyCPUTimeMSCap      *int64 `json:"daily_cpu_time_ms_cap,omitempty"`
	DailyMemoryMBMinCap    *int64 `json:"daily_memory_mb_min_cap,omitempty"`
	TelegramUserID         int64  `json:"telegram_user_id,omitempty"`
	SeedStarterAgent       bool   `json:"seed_starter_agent,omitempty"`
	StarterAgentName       string `json:"starter_agent_name,omitempty"`
	StarterModel           string `json:"starter_model,omitempty"`
	IssueToken             *bool  `json:"issue_token,omitempty"`
	TokenLabel             string `json:"token_label,omitempty"`
	TokenTTLS              int64  `json:"token_ttl_s,omitempty"`
}

func (u *UI) handleCellCreate(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	var req cellCreateReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.MaxAgents <= 0 {
		req.MaxAgents = u.deps.CellsCfg.MaxAgents()
	}
	if req.MaxChannels <= 0 {
		req.MaxChannels = u.deps.CellsCfg.MaxChannels()
	}
	if req.MaxSessions <= 0 {
		req.MaxSessions = u.deps.CellsCfg.MaxSessions()
	}
	resolveOpt := func(ptr *int64, def int64) (int64, bool) {
		if ptr == nil {
			return def, true
		}
		if *ptr < 0 {
			return 0, false
		}
		return *ptr, true
	}
	maxMem, ok1 := resolveOpt(req.MaxMemoryBytes, u.deps.CellsCfg.MaxMemoryBytes())
	maxTaskMem, ok2 := resolveOpt(req.MaxTaskMemoryBytes, u.deps.CellsCfg.MaxTaskMemoryBytes())
	maxStorage, ok3 := resolveOpt(req.MaxStorageBytes, u.deps.CellsCfg.MaxStorageBytes())
	dailyBW, ok4 := resolveOpt(req.DailyBandwidthBytesCap, u.deps.CellsCfg.DailyBandwidthBytes())
	dailyCPU, ok5 := resolveOpt(req.DailyCPUTimeMSCap, u.deps.CellsCfg.DefaultDailyCPUTimeMS)
	dailyMBMin, ok6 := resolveOpt(req.DailyMemoryMBMinCap, int64(u.deps.CellsCfg.DefaultDailyMemoryMBMin))
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		writeErr(w, http.StatusBadRequest, "resource limits must be >= 0 (0 = unlimited)")
		return
	}
	c, err := st.CreateCell(r.Context(), cells.Cell{
		ID:                     req.ID,
		OwnerUserID:            req.OwnerUserID,
		Plan:                   req.Plan,
		MaxAgents:              req.MaxAgents,
		MaxChannels:            req.MaxChannels,
		MaxSessions:            req.MaxSessions,
		DailyMicroUSDCap:       req.DailyMicroUSDCap,
		MaxMemoryBytes:         maxMem,
		MaxTaskMemoryBytes:     maxTaskMem,
		MaxStorageBytes:        maxStorage,
		DailyBandwidthBytesCap: dailyBW,
		DailyCPUTimeMSCap:      dailyCPU,
		DailyMemoryMBMinCap:    dailyMBMin,
		TelegramUserID:         req.TelegramUserID,
	})
	if err != nil {
		if errors.Is(err, cells.ErrConflict) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out := map[string]any{"ok": true, "cell": c}
	if req.SeedStarterAgent {
		seeded, serr := u.seedCellStarterAgent(r.Context(), st, c.ID, req.StarterAgentName, req.StarterModel)
		if serr != nil {
			writeErr(w, http.StatusBadRequest, serr.Error())
			return
		}
		out["seeded_agent"] = seeded
	}
	if req.IssueToken == nil || *req.IssueToken {
		label := req.TokenLabel
		if label == "" {
			label = "default"
		}
		ttl := time.Duration(req.TokenTTLS) * time.Second
		tok, meta, err := st.MintToken(r.Context(), c.ID, label, ttl)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["token"] = tok
		out["token_meta"] = meta
	}
	writeJSON(w, http.StatusCreated, out)
}

func (u *UI) handleCellGet(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	c, err := st.GetCell(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cell": c})
}

func (u *UI) handleCellUpdate(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	var req struct {
		OwnerUserID            string `json:"owner_user_id"`
		Status                 string `json:"status"`
		Plan                   string `json:"plan"`
		MaxAgents              int    `json:"max_agents"`
		MaxChannels            int    `json:"max_channels"`
		MaxSessions            int    `json:"max_sessions"`
		DailyMicroUSDCap       *int64 `json:"daily_micro_usd_cap"`
		MaxMemoryBytes         *int64 `json:"max_memory_bytes"`
		MaxTaskMemoryBytes     *int64 `json:"max_task_memory_bytes"`
		MaxStorageBytes        *int64 `json:"max_storage_bytes"`
		DailyBandwidthBytesCap *int64 `json:"daily_bandwidth_bytes_cap"`
		DailyCPUTimeMSCap      *int64 `json:"daily_cpu_time_ms_cap"`
		DailyMemoryMBMinCap    *int64 `json:"daily_memory_mb_min_cap"`
		TelegramUserID         *int64 `json:"telegram_user_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	optUpd := func(ptr *int64) (int64, bool) {
		if ptr == nil {
			return -1, true
		}
		if *ptr < 0 {
			return 0, false
		}
		return *ptr, true
	}
	capVal, u1 := optUpd(req.DailyMicroUSDCap)
	maxMem, u2 := optUpd(req.MaxMemoryBytes)
	maxTaskMem, u3 := optUpd(req.MaxTaskMemoryBytes)
	maxStorage, u4 := optUpd(req.MaxStorageBytes)
	dailyBW, u5 := optUpd(req.DailyBandwidthBytesCap)
	dailyCPU, u6 := optUpd(req.DailyCPUTimeMSCap)
	dailyMBMin, u7 := optUpd(req.DailyMemoryMBMinCap)
	if !u1 || !u2 || !u3 || !u4 || !u5 || !u6 || !u7 {
		writeErr(w, http.StatusBadRequest, "resource limits must be >= 0 (0 = unlimited)")
		return
	}
	var tgUID int64
	if req.TelegramUserID != nil {
		tgUID = *req.TelegramUserID
	}
	c, err := st.UpdateCell(r.Context(), cells.Cell{
		ID:                     r.PathValue("id"),
		OwnerUserID:            req.OwnerUserID,
		Status:                 req.Status,
		Plan:                   req.Plan,
		MaxAgents:              req.MaxAgents,
		MaxChannels:            req.MaxChannels,
		MaxSessions:            req.MaxSessions,
		DailyMicroUSDCap:       capVal,
		MaxMemoryBytes:         maxMem,
		MaxTaskMemoryBytes:     maxTaskMem,
		MaxStorageBytes:        maxStorage,
		DailyBandwidthBytesCap: dailyBW,
		DailyCPUTimeMSCap:      dailyCPU,
		DailyMemoryMBMinCap:    dailyMBMin,
		TelegramUserID:         tgUID,
	})
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if c.Status == cells.StatusSuspended && u.deps.Agents != nil {
		u.deps.Agents.EvictCell(c.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cell": c})
}

func (u *UI) handleCellDelete(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if chs, err := st.ListChannels(r.Context(), id); err == nil && u.deps.Creds != nil {
		for _, ch := range chs {
			if ch.Type == "telegram" && ch.SecretService != "" {
				if sec, found, gerr := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(id), ch.SecretService); gerr == nil && found && sec.Value != "" {
					_ = u.deleteTelegramWebhook(r.Context(), sec.Value)
				}
			}
			if ch.SecretService != "" {
				_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(id), ch.SecretService)
			}
			if ch.WebhookSecretService != "" {
				_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(id), ch.WebhookSecretService)
			}
		}
	}
	if u.deps.Agents != nil {
		u.deps.Agents.EvictCell(id)
	}
	if u.deps.OnCellDeleted != nil {
		u.deps.OnCellDeleted(r.Context(), id)
	}
	if err := st.DeleteCell(r.Context(), id); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (u *UI) handleCellTokensList(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := st.GetCell(r.Context(), id); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tokens, err := st.ListTokens(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tokens": tokens})
}

func (u *UI) handleCellTokenMint(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	var req struct {
		Label string `json:"label"`
		TTLS  int64  `json:"ttl_s"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	tok, meta, err := st.MintToken(r.Context(), r.PathValue("id"), req.Label, time.Duration(req.TTLS)*time.Second)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cell not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "token": tok, "token_meta": meta})
}

func (u *UI) handleCellTokenRevoke(w http.ResponseWriter, r *http.Request) {
	st, ok := u.cellsReady(w)
	if !ok {
		return
	}
	if err := st.RevokeToken(r.Context(), r.PathValue("id"), r.PathValue("tid")); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "token not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *UI) seedCellStarterAgent(ctx context.Context, st *cells.Store, cellID, agentName, model string) (string, error) {
	name := strings.TrimSpace(agentName)
	if name == "" {
		name = "assistant"
	}
	if !cells.ValidResourceName(name) {
		return "", errors.New("starter_agent_name must be 1-64 chars of letters, digits, ., _, or -")
	}
	model = strings.TrimSpace(model)
	if model == "" && len(u.deps.CellsCfg.SharedModels) > 0 {
		model = strings.TrimSpace(u.deps.CellsCfg.SharedModels[0])
	}
	if model == "" {
		return "", errors.New("seed_starter_agent requires starter_model or runtime.cells.shared_models")
	}

	a := config.Agent{
		Model:        model,
		Capabilities: []string{"llm.chat", "memory", "session.state"},
		Loop:         "./" + name + ".ts",
	}
	loopSrc := fmt.Sprintf("// af-prelude-version: %d\nfunction loop() {\n  while (true) {\n    const m = session.inbox();\n    if (!m || !m.text) continue;\n    const r = af.llm.chat({ messages: [{ role: \"user\", content: m.text }] });\n    session.reply(r.text || \"\");\n  }\n}\n", vm.PreludeVersion)
	instrMD := "You are a helpful AI assistant."

	// Upgrade to the built-in Telegram starter template when catalog tools exist.
	for _, tpl := range studio.Templates() {
		if tpl.Name == "telegram-group-bot-fts" && tpl.Loop != "" {
			loopSrc = tpl.Loop
			if tpl.Instructions != "" {
				instrMD = tpl.Instructions
			}
			a.Capabilities = append([]string(nil), tpl.Capabilities...)
			if u.deps.StudioCatalog != nil {
				cat := u.deps.StudioCatalog()
				toolSet := map[string]bool{}
				for _, tn := range cat.Tools {
					toolSet[tn] = true
				}
				var skills []string
				for _, sk := range tpl.Skills {
					if toolSet[sk] {
						skills = append(skills, sk)
					}
				}
				a.Skills = skills
			}
			break
		}
	}

	yamlText, err := studio.MarshalAgent(a)
	if err != nil {
		return "", err
	}
	if _, err := st.PutAgent(ctx, cells.AgentRecord{
		CellID:         cellID,
		Name:           name,
		AgentYAML:      yamlText,
		LoopSrc:        loopSrc,
		InstructionsMD: instrMD,
	}); err != nil {
		return "", err
	}
	if u.deps.Agents != nil && u.deps.BuildCellAgent != nil {
		if def, berr := u.deps.BuildCellAgent(ctx, cellID, name, a, loopSrc, instrMD); berr == nil {
			_ = u.deps.Agents.UpsertAgent(cells.Qualify(cellID, name), def)
		}
	}
	return name, nil
}
