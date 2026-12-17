package adminapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/workerqueue"
)

func (u *UI) handleWorkersList(w http.ResponseWriter, r *http.Request) {
	if u.deps.WorkerQueue == nil {
		writeErr(w, http.StatusServiceUnavailable, "worker queue is not configured")
		return
	}
	list, err := u.deps.WorkerQueue.ListWorkers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []workerqueue.WorkerInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"workers": list,
	})
}

func (u *UI) handleWorkerTokensList(w http.ResponseWriter, r *http.Request) {
	if u.deps.WorkerQueue == nil {
		writeErr(w, http.StatusServiceUnavailable, "worker queue is not configured")
		return
	}
	list, err := u.deps.WorkerQueue.ListTokens(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []workerqueue.TokenInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"tokens": list,
	})
}

func (u *UI) handleWorkerTokenCreate(w http.ResponseWriter, r *http.Request) {
	if u.deps.WorkerQueue == nil {
		writeErr(w, http.StatusServiceUnavailable, "worker queue is not configured")
		return
	}
	var body struct {
		Name       string   `json:"name"`
		Labels     []string `json:"labels"`
		TTLSeconds int64    `json:"ttl_seconds,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if !u.deps.CellsCfg.AllowsWorker(body.Labels) {
		writeErr(w, http.StatusForbidden, "worker outside configured workload")
		return
	}
	if u.deps.CellsCfg.Workload == "demo" {
		id := ""
		for _, l := range body.Labels {
			if strings.HasPrefix(l, "browser:") {
				id = strings.TrimPrefix(l, "browser:")
			}
		}
		st, ok := u.cellsReady(w)
		if !ok {
			return
		}
		c, err := st.GetCell(r.Context(), id)
		if err != nil || c.Status != "active" || !u.deps.CellsCfg.AllowsCell(c.ID, c.Plan, c.WorkerLabels) {
			writeErr(w, http.StatusForbidden, "active demo cell required")
			return
		}
		if body.TTLSeconds == 0 || body.TTLSeconds > 7200 {
			body.TTLSeconds = 7200
		}
	}
	if body.TTLSeconds < 0 {
		writeErr(w, http.StatusBadRequest, "ttl_seconds must be >= 0")
		return
	}
	plain, info, err := u.deps.WorkerQueue.MintTokenWithTTL(r.Context(), body.Name, body.Labels, time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":    true,
		"token": plain,
		"info":  info,
	})
}

func (u *UI) handleWorkerTokenDelete(w http.ResponseWriter, r *http.Request) {
	if u.deps.WorkerQueue == nil {
		writeErr(w, http.StatusServiceUnavailable, "worker queue is not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "token id is required")
		return
	}
	if err := u.deps.WorkerQueue.RevokeToken(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
