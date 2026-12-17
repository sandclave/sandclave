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
	ID                     string    `json:"id"`
	OwnerUserID            string    `json:"owner_user_id"`
	Plan                   string    `json:"plan"`
	MaxAgents              int       `json:"max_agents"`
	MaxChannels            int       `json:"max_channels"`
	MaxSessions            int       `json:"max_sessions"`
	DailyMicroUSDCap       int64     `json:"daily_micro_usd_cap"`
	DailyTokensCap         int64     `json:"daily_tokens_cap"`
	MaxMemoryBytes         *int64    `json:"max_memory_bytes,omitempty"`
	MaxTaskMemoryBytes     *int64    `json:"max_task_memory_bytes,omitempty"`
	MaxStorageBytes        *int64    `json:"max_storage_bytes,omitempty"`
	DailyBandwidthBytesCap *int64    `json:"daily_bandwidth_bytes_cap,omitempty"`
	DailyCPUTimeMSCap      *int64    `json:"daily_cpu_time_ms_cap,omitempty"`
	DailyMemoryMBMinCap    *int64    `json:"daily_memory_mb_min_cap,omitempty"`
	InboxMaxDepth          *int      `json:"inbox_max_depth,omitempty"`
	CellInboxMaxDepth      *int      `json:"cell_inbox_max_depth,omitempty"`
	MaxMessageBytes        *int      `json:"max_message_bytes,omitempty"`
	MaxJobTimeoutS         *int      `json:"max_job_timeout_s,omitempty"`
	MaxBgJobTimeoutS       *int      `json:"max_bg_job_timeout_s,omitempty"`
	SyncQueueWaitS         *int      `json:"sync_queue_wait_s,omitempty"`
	BgQueueWaitS           *int      `json:"bg_queue_wait_s,omitempty"`
	MaxConcurrentJobs      *int      `json:"max_concurrent_jobs,omitempty"`
	MaxQueuedJobs          *int      `json:"max_queued_jobs,omitempty"`
	MaxJobCPUs             *float64  `json:"max_job_cpus,omitempty"`
	MaxJobPIDs             *int      `json:"max_job_pids,omitempty"`
	MaxJobTmpBytes         *int64    `json:"max_job_tmp_bytes,omitempty"`
	MaxJobOutputBytes      *int64    `json:"max_job_output_bytes,omitempty"`
	MaxWriteBackFiles      *int      `json:"max_write_back_files,omitempty"`
	MaxWriteBackBytes      *int64    `json:"max_write_back_bytes,omitempty"`
	VMSliceTimeoutMS       *int      `json:"vm_slice_timeout_ms,omitempty"`
	VMMaxOpsPerTurn        *int      `json:"vm_max_ops_per_turn,omitempty"`
	VMTurnTimeoutS         *int      `json:"vm_turn_timeout_s,omitempty"`
	VMMemoryBytes          *int64    `json:"vm_memory_bytes,omitempty"`
	TelegramUserID         int64     `json:"telegram_user_id,omitempty"`
	WorkerLabels           *[]string `json:"worker_labels,omitempty"`
	EgressProfile          string    `json:"egress_profile,omitempty"`
	SeedStarterAgent       bool      `json:"seed_starter_agent,omitempty"`
	StarterAgentName       string    `json:"starter_agent_name,omitempty"`
	StarterModel           string    `json:"starter_model,omitempty"`
	IssueToken             *bool     `json:"issue_token,omitempty"`
	TokenLabel             string    `json:"token_label,omitempty"`
	TokenTTLS              int64     `json:"token_ttl_s,omitempty"`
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
	var createLabels []string
	if req.WorkerLabels != nil {
		createLabels = *req.WorkerLabels
	}
	if !u.deps.CellsCfg.AllowsCell(req.ID, req.Plan, createLabels) {
		writeErr(w, http.StatusForbidden, "cell outside configured workload")
		return
	}
	if strings.EqualFold(strings.TrimSpace(req.Plan), "demo") && u.deps.CellsCfg.MaxDemoCells > 0 {
		cnt, cerr := st.CountCellsByPlan(r.Context(), "demo")
		if cerr != nil {
			writeErr(w, http.StatusInternalServerError, cerr.Error())
			return
		}
		if cnt >= u.deps.CellsCfg.MaxDemoCells {
			writeErr(w, http.StatusTooManyRequests, "demo cell capacity reached")
			return
		}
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
	resolveOptInt := func(ptr *int, def int) (int, bool) {
		if ptr == nil {
			return def, true
		}
		if *ptr < 0 {
			return 0, false
		}
		return *ptr, true
	}
	resolveOptFloat := func(ptr *float64, def float64) (float64, bool) {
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
	inboxMax, okg1 := resolveOptInt(req.InboxMaxDepth, u.deps.CellsCfg.DefaultInboxMaxDepth)
	cellInboxMax, okg2 := resolveOptInt(req.CellInboxMaxDepth, u.deps.CellsCfg.DefaultCellInboxDepth)
	maxMsgBytes, okg3 := resolveOptInt(req.MaxMessageBytes, u.deps.CellsCfg.DefaultMaxMessageBytes)
	maxJobTimeout, okg4 := resolveOptInt(req.MaxJobTimeoutS, u.deps.CellsCfg.DefaultMaxJobTimeoutS)
	maxBgTimeout, okg5 := resolveOptInt(req.MaxBgJobTimeoutS, u.deps.CellsCfg.DefaultMaxBgJobTimeoutS)
	syncWait, okg6 := resolveOptInt(req.SyncQueueWaitS, u.deps.CellsCfg.DefaultSyncQueueWaitS)
	bgWait, okg7 := resolveOptInt(req.BgQueueWaitS, u.deps.CellsCfg.DefaultBgQueueWaitS)
	maxConcJobs, okg8 := resolveOptInt(req.MaxConcurrentJobs, u.deps.CellsCfg.DefaultMaxConcurrentJob)
	maxQueuedJobs, okg9 := resolveOptInt(req.MaxQueuedJobs, u.deps.CellsCfg.DefaultMaxQueuedJobs)
	maxJobCPUs, okg10 := resolveOptFloat(req.MaxJobCPUs, u.deps.CellsCfg.DefaultMaxJobCPUs)
	maxJobPIDs, okg11 := resolveOptInt(req.MaxJobPIDs, u.deps.CellsCfg.DefaultMaxJobPIDs)
	maxJobTmp, okg12 := resolveOpt(req.MaxJobTmpBytes, u.deps.CellsCfg.MaxJobTmpBytes())
	maxJobOut, okg13 := resolveOpt(req.MaxJobOutputBytes, u.deps.CellsCfg.MaxJobOutputBytes())
	maxWBFiles, okg14 := resolveOptInt(req.MaxWriteBackFiles, u.deps.CellsCfg.DefaultWriteBackFiles)
	maxWBBytes, okg15 := resolveOpt(req.MaxWriteBackBytes, u.deps.CellsCfg.MaxWriteBackBytes())
	vmSliceMS, okg16 := resolveOptInt(req.VMSliceTimeoutMS, u.deps.CellsCfg.DefaultVMSliceTimeoutMS)
	vmMaxOps, okg17 := resolveOptInt(req.VMMaxOpsPerTurn, u.deps.CellsCfg.DefaultVMMaxOpsPerTurn)
	vmTurnS, okg18 := resolveOptInt(req.VMTurnTimeoutS, u.deps.CellsCfg.DefaultVMTurnTimeoutS)
	vmMemBytes, okg19 := resolveOpt(req.VMMemoryBytes, u.deps.CellsCfg.VMMemoryBytes())
	if req.DailyMicroUSDCap < 0 || req.DailyTokensCap < 0 ||
		!ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 ||
		!okg1 || !okg2 || !okg3 || !okg4 || !okg5 || !okg6 || !okg7 ||
		!okg8 || !okg9 || !okg10 || !okg11 || !okg12 || !okg13 || !okg14 ||
		!okg15 || !okg16 || !okg17 || !okg18 || !okg19 {
		writeErr(w, http.StatusBadRequest, "resource limits must be >= 0 (0 = unlimited)")
		return
	}
	egressProf := strings.TrimSpace(req.EgressProfile)
	if egressProf != "" && u.deps.Cfg != nil {
		if _, ok := u.deps.Cfg.Profiles.Egress[egressProf]; !ok {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown egress_profile %q", egressProf))
			return
		}
	}
	c, err := st.CreateCell(r.Context(), cells.Cell{
		ID:                     req.ID,
		OwnerUserID:            req.OwnerUserID,
		Plan:                   req.Plan,
		MaxAgents:              req.MaxAgents,
		MaxChannels:            req.MaxChannels,
		MaxSessions:            req.MaxSessions,
		DailyMicroUSDCap:       req.DailyMicroUSDCap,
		DailyTokensCap:         req.DailyTokensCap,
		MaxMemoryBytes:         maxMem,
		MaxTaskMemoryBytes:     maxTaskMem,
		MaxStorageBytes:        maxStorage,
		DailyBandwidthBytesCap: dailyBW,
		DailyCPUTimeMSCap:      dailyCPU,
		DailyMemoryMBMinCap:    dailyMBMin,
		InboxMaxDepth:          inboxMax,
		CellInboxMaxDepth:      cellInboxMax,
		MaxMessageBytes:        maxMsgBytes,
		MaxJobTimeoutS:         maxJobTimeout,
		MaxBgJobTimeoutS:       maxBgTimeout,
		SyncQueueWaitS:         syncWait,
		BgQueueWaitS:           bgWait,
		MaxConcurrentJobs:      maxConcJobs,
		MaxQueuedJobs:          maxQueuedJobs,
		MaxJobCPUs:             maxJobCPUs,
		MaxJobPIDs:             maxJobPIDs,
		MaxJobTmpBytes:         maxJobTmp,
		MaxJobOutputBytes:      maxJobOut,
		MaxWriteBackFiles:      maxWBFiles,
		MaxWriteBackBytes:      maxWBBytes,
		VMSliceTimeoutMS:       vmSliceMS,
		VMMaxOpsPerTurn:        vmMaxOps,
		VMTurnTimeoutS:         vmTurnS,
		VMMemoryBytes:          vmMemBytes,
		TelegramUserID:         req.TelegramUserID,
		WorkerLabels:           createLabels,
		EgressProfile:          egressProf,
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
		OwnerUserID            string    `json:"owner_user_id"`
		Status                 string    `json:"status"`
		Plan                   string    `json:"plan"`
		MaxAgents              *int      `json:"max_agents"`
		MaxChannels            *int      `json:"max_channels"`
		MaxSessions            *int      `json:"max_sessions"`
		DailyMicroUSDCap       *int64    `json:"daily_micro_usd_cap"`
		DailyTokensCap         *int64    `json:"daily_tokens_cap"`
		MaxMemoryBytes         *int64    `json:"max_memory_bytes"`
		MaxTaskMemoryBytes     *int64    `json:"max_task_memory_bytes"`
		MaxStorageBytes        *int64    `json:"max_storage_bytes"`
		DailyBandwidthBytesCap *int64    `json:"daily_bandwidth_bytes_cap"`
		DailyCPUTimeMSCap      *int64    `json:"daily_cpu_time_ms_cap"`
		DailyMemoryMBMinCap    *int64    `json:"daily_memory_mb_min_cap"`
		InboxMaxDepth          *int      `json:"inbox_max_depth"`
		CellInboxMaxDepth      *int      `json:"cell_inbox_max_depth"`
		MaxMessageBytes        *int      `json:"max_message_bytes"`
		MaxJobTimeoutS         *int      `json:"max_job_timeout_s"`
		MaxBgJobTimeoutS       *int      `json:"max_bg_job_timeout_s"`
		SyncQueueWaitS         *int      `json:"sync_queue_wait_s"`
		BgQueueWaitS           *int      `json:"bg_queue_wait_s"`
		MaxConcurrentJobs      *int      `json:"max_concurrent_jobs"`
		MaxQueuedJobs          *int      `json:"max_queued_jobs"`
		MaxJobCPUs             *float64  `json:"max_job_cpus"`
		MaxJobPIDs             *int      `json:"max_job_pids"`
		MaxJobTmpBytes         *int64    `json:"max_job_tmp_bytes"`
		MaxJobOutputBytes      *int64    `json:"max_job_output_bytes"`
		MaxWriteBackFiles      *int      `json:"max_write_back_files"`
		MaxWriteBackBytes      *int64    `json:"max_write_back_bytes"`
		VMSliceTimeoutMS       *int      `json:"vm_slice_timeout_ms"`
		VMMaxOpsPerTurn        *int      `json:"vm_max_ops_per_turn"`
		VMTurnTimeoutS         *int      `json:"vm_turn_timeout_s"`
		VMMemoryBytes          *int64    `json:"vm_memory_bytes"`
		TelegramUserID         *int64    `json:"telegram_user_id"`
		WorkerLabels           *[]string `json:"worker_labels"`
		EgressProfile          *string   `json:"egress_profile"`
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
	optUpdInt := func(ptr *int) (int, bool) {
		if ptr == nil {
			return -1, true
		}
		if *ptr < 0 {
			return 0, false
		}
		return *ptr, true
	}
	optUpdFloat := func(ptr *float64) (float64, bool) {
		if ptr == nil {
			return -1, true
		}
		if *ptr < 0 {
			return 0, false
		}
		return *ptr, true
	}
	capVal, u1 := optUpd(req.DailyMicroUSDCap)
	tokCapVal, uTok := optUpd(req.DailyTokensCap)
	maxMem, u2 := optUpd(req.MaxMemoryBytes)
	maxTaskMem, u3 := optUpd(req.MaxTaskMemoryBytes)
	maxStorage, u4 := optUpd(req.MaxStorageBytes)
	dailyBW, u5 := optUpd(req.DailyBandwidthBytesCap)
	dailyCPU, u6 := optUpd(req.DailyCPUTimeMSCap)
	dailyMBMin, u7 := optUpd(req.DailyMemoryMBMinCap)
	inboxMax, ug1 := optUpdInt(req.InboxMaxDepth)
	cellInboxMax, ug2 := optUpdInt(req.CellInboxMaxDepth)
	maxMsgBytes, ug3 := optUpdInt(req.MaxMessageBytes)
	maxJobTimeout, ug4 := optUpdInt(req.MaxJobTimeoutS)
	maxBgTimeout, ug5 := optUpdInt(req.MaxBgJobTimeoutS)
	syncWait, ug6 := optUpdInt(req.SyncQueueWaitS)
	bgWait, ug7 := optUpdInt(req.BgQueueWaitS)
	maxConcJobs, ug8 := optUpdInt(req.MaxConcurrentJobs)
	maxQueuedJobs, ug9 := optUpdInt(req.MaxQueuedJobs)
	maxJobCPUs, ug10 := optUpdFloat(req.MaxJobCPUs)
	maxJobPIDs, ug11 := optUpdInt(req.MaxJobPIDs)
	maxJobTmp, ug12 := optUpd(req.MaxJobTmpBytes)
	maxJobOut, ug13 := optUpd(req.MaxJobOutputBytes)
	maxWBFiles, ug14 := optUpdInt(req.MaxWriteBackFiles)
	maxWBBytes, ug15 := optUpd(req.MaxWriteBackBytes)
	vmSliceMS, ug16 := optUpdInt(req.VMSliceTimeoutMS)
	vmMaxOps, ug17 := optUpdInt(req.VMMaxOpsPerTurn)
	vmTurnS, ug18 := optUpdInt(req.VMTurnTimeoutS)
	vmMemBytes, ug19 := optUpd(req.VMMemoryBytes)
	updMaxAgents, validMaxAgents := optUpdInt(req.MaxAgents)
	if !validMaxAgents {
		writeErr(w, 400, "limits must be nonnegative")
		return
	}
	updMaxChannels, validMaxChannels := optUpdInt(req.MaxChannels)
	if !validMaxChannels {
		writeErr(w, 400, "limits must be nonnegative")
		return
	}
	updMaxSessions, validMaxSessions := optUpdInt(req.MaxSessions)
	if !validMaxSessions {
		writeErr(w, 400, "limits must be nonnegative")
		return
	}
	if !u1 || !uTok || !u2 || !u3 || !u4 || !u5 || !u6 || !u7 ||
		!ug1 || !ug2 || !ug3 || !ug4 || !ug5 || !ug6 || !ug7 ||
		!ug8 || !ug9 || !ug10 || !ug11 || !ug12 || !ug13 || !ug14 ||
		!ug15 || !ug16 || !ug17 || !ug18 || !ug19 {
		writeErr(w, http.StatusBadRequest, "resource limits must be >= 0 (0 = unlimited)")
		return
	}
	var tgUID int64
	if req.TelegramUserID != nil {
		tgUID = *req.TelegramUserID
	}
	var updLabels []string
	if req.WorkerLabels != nil {
		updLabels = make([]string, len(*req.WorkerLabels))
		copy(updLabels, *req.WorkerLabels)
	}
	if u.deps.CellsCfg.Workload != "" {
		cell, err := st.GetCell(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusNotFound, "cell unavailable")
			return
		}
		if req.Plan != "" {
			cell.Plan = req.Plan
		}
		if updLabels != nil {
			cell.WorkerLabels = updLabels
		}
		if !u.deps.CellsCfg.AllowsCell(cell.ID, cell.Plan, cell.WorkerLabels) {
			writeErr(w, http.StatusForbidden, "cell outside configured workload")
			return
		}
	}
	var updEgressProfile string
	var clearEgressProfile bool
	if req.EgressProfile != nil {
		trimmed := strings.TrimSpace(*req.EgressProfile)
		if trimmed == "" {
			clearEgressProfile = true
		} else {
			if u.deps.Cfg != nil {
				if _, ok := u.deps.Cfg.Profiles.Egress[trimmed]; !ok {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown egress_profile %q", trimmed))
					return
				}
			}
			updEgressProfile = trimmed
		}
	}
	c, err := st.PatchCell(r.Context(), cells.Cell{
		ID:                     r.PathValue("id"),
		OwnerUserID:            req.OwnerUserID,
		Status:                 req.Status,
		Plan:                   req.Plan,
		MaxAgents:              updMaxAgents,
		MaxChannels:            updMaxChannels,
		MaxSessions:            updMaxSessions,
		DailyMicroUSDCap:       capVal,
		DailyTokensCap:         tokCapVal,
		MaxMemoryBytes:         maxMem,
		MaxTaskMemoryBytes:     maxTaskMem,
		MaxStorageBytes:        maxStorage,
		DailyBandwidthBytesCap: dailyBW,
		DailyCPUTimeMSCap:      dailyCPU,
		DailyMemoryMBMinCap:    dailyMBMin,
		InboxMaxDepth:          inboxMax,
		CellInboxMaxDepth:      cellInboxMax,
		MaxMessageBytes:        maxMsgBytes,
		MaxJobTimeoutS:         maxJobTimeout,
		MaxBgJobTimeoutS:       maxBgTimeout,
		SyncQueueWaitS:         syncWait,
		BgQueueWaitS:           bgWait,
		MaxConcurrentJobs:      maxConcJobs,
		MaxQueuedJobs:          maxQueuedJobs,
		MaxJobCPUs:             maxJobCPUs,
		MaxJobPIDs:             maxJobPIDs,
		MaxJobTmpBytes:         maxJobTmp,
		MaxJobOutputBytes:      maxJobOut,
		MaxWriteBackFiles:      maxWBFiles,
		MaxWriteBackBytes:      maxWBBytes,
		VMSliceTimeoutMS:       vmSliceMS,
		VMMaxOpsPerTurn:        vmMaxOps,
		VMTurnTimeoutS:         vmTurnS,
		VMMemoryBytes:          vmMemBytes,
		TelegramUserID:         tgUID,
		WorkerLabels:           updLabels,
		EgressProfile:          updEgressProfile,
		ClearEgressProfile:     clearEgressProfile,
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
	_, ok := u.cellsReady(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := u.DeleteCell(r.Context(), id); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, 404, "cell not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": id})
}

// DeleteCell applies the same cleanup to operator deletions and expired demos.
func (u *UI) DeleteCell(ctx context.Context, id string) error {
	st := u.deps.Cells
	if _, err := st.GetCell(ctx, id); err != nil {
		return err
	}
	if chs, err := st.ListChannels(ctx, id); err == nil && u.deps.Creds != nil {
		for _, ch := range chs {
			if ch.Type == "telegram" && ch.SecretService != "" {
				if sec, found, gerr := u.deps.Creds.Get(ctx, cells.SystemCredBucket(id), ch.SecretService); gerr == nil && found && sec.Value != "" {
					_ = u.deleteTelegramWebhook(ctx, id, sec.Value)
				}
			}
			if ch.SecretService != "" {
				_ = u.deps.Creds.Delete(ctx, cells.SystemCredBucket(id), ch.SecretService)
			}
			if ch.WebhookSecretService != "" {
				_ = u.deps.Creds.Delete(ctx, cells.SystemCredBucket(id), ch.WebhookSecretService)
			}
		}
	}
	if u.deps.Agents != nil {
		u.deps.Agents.EvictCell(id)
	}
	if u.deps.OnCellDeleted != nil {
		u.deps.OnCellDeleted(ctx, id)
	}
	if u.deps.Models != nil {
		models, err := st.ListModels(ctx, id)
		if err != nil {
			return err
		}
		for _, model := range models {
			u.deps.Models.Remove(cells.Qualify(id, model.Name))
		}
	}
	if u.deps.Creds != nil {
		for _, bucket := range []string{cells.CredBucket(id), cells.SystemCredBucket(id)} {
			if err := u.deps.Creds.DeleteUser(ctx, bucket); err != nil {
				return err
			}
		}
	}
	if q := u.deps.WorkerQueue; q != nil {
		tokens, err := q.ListTokens(ctx)
		if err != nil {
			return err
		}
		wantCell := "cell:" + id
		wantBrowser := "browser:" + id
		for _, tok := range tokens {
			if tok.RevokedAt != 0 {
				continue
			}
			for _, label := range tok.Labels {
				norm := strings.TrimSpace(label)
				if strings.EqualFold(norm, wantCell) || strings.EqualFold(norm, wantBrowser) {
					if err := q.RevokeToken(ctx, tok.ID); err != nil {
						return err
					}
					break
				}
			}
		}
		if err := q.CancelCell(ctx, id); err != nil {
			return err
		}
	}
	if msvc := u.mediaService(); msvc != nil {
		tenant := cells.TenantID(id)
		for _, sc := range []string{tenant, "user:" + tenant} {
			if _, err := msvc.PurgeScope(ctx, sc); err != nil {
				return err
			}
		}
		if _, err := msvc.PurgeScopePrefix(ctx, "agent:"+tenant+"/"); err != nil {
			return err
		}
	}
	if u.deps.DeleteCellFiles != nil {
		if err := u.deps.DeleteCellFiles(ctx, id); err != nil {
			return err
		}
	}
	if u.deps.DeleteCellRuntime != nil {
		if err := u.deps.DeleteCellRuntime(ctx, id); err != nil {
			return err
		}
	}
	if u.deps.DeleteCellMemory != nil {
		if err := u.deps.DeleteCellMemory(ctx, id); err != nil {
			return err
		}
	}
	return st.DeleteCell(ctx, id)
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
	loopSrc := fmt.Sprintf("// af-prelude-version: %d\nfunction loop() {\n  while (true) {\n    const m = session.inbox();\n    if (!m || !m.text) continue;\n    const r = llm.chat([{ role: \"user\", content: m.text }]);\n    session.send((r && r.text) || \"\");\n  }\n}\n", vm.PreludeVersion)
	instrMD := "You are a helpful AI assistant."

	// Upgrade to the built-in Telegram starter template when catalog tools exist.
	for _, tpl := range studio.Templates() {
		if tpl.Name == "telegram-group-bot-fts" && tpl.Loop != "" {
			loopSrc = tpl.Loop
			if tpl.Instructions != "" {
				instrMD = tpl.Instructions
			}
			a.Capabilities = append([]string(nil), tpl.Capabilities...)
			if len(tpl.Extras) > 0 || len(tpl.Settings) > 0 {
				a.Extras = make(map[string]any, len(tpl.Extras)+len(tpl.Settings))
				for k, v := range tpl.Extras {
					a.Extras[k] = v
				}
				for _, st := range tpl.Settings {
					if _, exists := a.Extras[st.Key]; !exists && st.Default != nil {
						a.Extras[st.Key] = st.Default
					}
				}
			}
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
